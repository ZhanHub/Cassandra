"""Train the offline phishing text model.

Recommended (modern mail, everything runs on this laptop):

    python -m app.phishing.export_mailbox --count 800
    python -m app.phishing.train --eml-legit data\\train\\legit --eml-phish ..\\phishing_pot-main\\phishing_pot-main\\email

  * --eml-phish  real phishing .eml letters (Phishing Pot, 2023-2026)
  * --eml-legit  real normal letters from your own Inbox (export_mailbox)
  * data/train/base_corpus.csv.gz (if present) — compact English base corpus
    (Nazario, Nigerian, SpamAssassin, Ling, CEAS, Enron; Twente as external test)
  * datasets/phishing/*.csv — Russian/Kazakh letters

The .eml sets are split by sender domain: train 60% / tune 20% / test 20%.
The threshold is chosen on "tune" (max recall while false alarms on normal
mail stay <= --max-fpr); all numbers in config.json are measured on "test",
which the model never saw. Finally the WHOLE engine (rules + new model) is
run on the test letters, so the report shows real false alarms.

Old mode (original CSV corpora folder):

    python -m app.phishing.train --english-dir "C:\\path\\to\\phishing_dataset"

Data:
  * English corpora (folder from the original notebook): Nazario, Nigerian
    Fraud, SpamAssassin, CEAS-08, Enron, Ling. Positives are phishing, fraud
    and spam; negatives are legitimate mail.
  * External English test: Phishing_validation_emails.csv (Univ. of Twente,
    2 000 letters) — never used for training.
  * Russian/Kazakh train: datasets/phishing/ru_kz_generated.csv and
    datasets/phishing/notebook_ru_kz.csv (examples from the first notebook).
  * Russian/Kazakh test: datasets/phishing/ru_kz_test.csv — hand-written,
    different wording, never used for training.

Writes app/phishing/model_data/tfidf_lr.npz and config.json with metrics.
Without --english-dir it trains on RU/KZ data only (much weaker on English).
"""
import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

import numpy as np

from .textmodel import CONFIG, MODEL_DIR, VECTORIZER_PARAMS, WEIGHTS, make_vectorizer, normalize

DATASETS = os.path.join("datasets", "phishing")
ENGLISH_SOURCES = [
    # (relative path, max rows, description)
    (os.path.join("archive (1)", "Nazario_5.csv"), None, "Nazario (phishing)"),
    (os.path.join("archive", "Nigerian_Fraud.csv"), None, "Nigerian fraud"),
    (os.path.join("archive", "SpamAssasin.csv"), None, "SpamAssassin"),
    (os.path.join("archive", "Ling.csv"), None, "Ling"),
    (os.path.join("archive", "CEAS_08.csv"), 9000, "CEAS-08"),
    (os.path.join("archive", "Enron.csv"), 9000, "Enron"),
]
TWENTE = os.path.join("13474746", "Phishing_validation_emails.csv")
RU_KZ_WEIGHT = 12.0


def _read_csv(path):
    import pandas as pd
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))
    return pd.read_csv(path, on_bad_lines="skip", encoding_errors="replace")


def load_english(root: str, seed: int = 42):
    texts, labels, sources = [], [], {}
    for rel, cap, name in ENGLISH_SOURCES:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            print(f"  skip (not found): {rel}")
            continue
        df = _read_csv(path)
        df["text"] = (df.get("subject", "").fillna("").astype(str) + " " + df.get("body", "").fillna("").astype(str))
        df = df[df["text"].str.strip().str.len() > 20].dropna(subset=["label"])
        if cap and len(df) > cap:
            df = df.sample(n=cap, random_state=seed)
        texts += df["text"].tolist()
        labels += df["label"].astype(int).tolist()
        sources[name] = int(len(df))
        print(f"  {name:18s} {len(df):6d}")
    return texts, labels, sources


def load_twente(root: str):
    path = os.path.join(root, TWENTE)
    if not os.path.exists(path):
        return [], []
    df = _read_csv(path).dropna()
    return df["Email Text"].astype(str).tolist(), (df["Email Type"] == "Phishing Email").astype(int).tolist()


def load_local(name: str):
    path = os.path.join(DATASETS, name)
    if not os.path.exists(path):
        return [], [], []
    with open(path, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return [r["text"] for r in rows], [int(r["label"]) for r in rows], [r.get("lang", "") for r in rows]


def metrics(y_true, proba, threshold=0.5) -> dict:
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
    y_pred = (np.asarray(proba) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "n": int(len(y_true)),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "confusion": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
    }


# ---------------------------------------------------------------------------
# Modern mode: real .eml letters (Phishing Pot + your own Inbox)
# ---------------------------------------------------------------------------
BASE_CORPUS = os.path.join("data", "train", "base_corpus.csv.gz")


def load_base(path: str = BASE_CORPUS):
    """Compact English corpus prepared from the original notebook data (already normalized)."""
    import gzip
    train_x, train_y, test_x, test_y, sources = [], [], [], [], {}
    if not os.path.exists(path):
        return train_x, train_y, test_x, test_y, sources
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))
    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if row["split"] == "test":
                test_x.append(row["text"]); test_y.append(int(row["label"]))
            else:
                train_x.append(row["text"]); train_y.append(int(row["label"]))
                sources[row["source"]] = sources.get(row["source"], 0) + 1
    return train_x, train_y, test_x, test_y, sources


def load_eml_dir(folder: str, limit: int = 0, seed: int = 42):
    """Read .eml files -> list of dicts {text, group, name}. text is exactly what
    the engine gives the model (subject + visible body)."""
    import random
    from .domains import registered_domain
    from .message import from_eml
    names = sorted(f for f in os.listdir(folder) if f.lower().endswith(".eml"))
    if limit and len(names) > limit:
        random.Random(seed).shuffle(names)
        names = names[:limit]
    out = []
    for i, name in enumerate(names, 1):
        try:
            with open(os.path.join(folder, name), "rb") as fh:
                msg = from_eml(fh.read())
        except Exception:
            continue
        text = msg.visible_text
        if len(text.strip()) < 20:
            continue
        domain = (msg.from_addr or "").rsplit("@", 1)[-1].lower()
        out.append({"text": text, "group": registered_domain(domain) if domain else name, "name": name})
        if i % 1000 == 0:
            print(f"    {i}/{len(names)}")
    return out


def split_by_group(items: list, seed: int = 42, parts=(0.6, 0.2)):
    """Split so that all letters of one sender domain land in the same part
    (otherwise near-identical newsletters leak from train into test)."""
    import random
    groups = {}
    for it in items:
        groups.setdefault(it["group"], []).append(it)
    keys = sorted(groups)
    random.Random(seed).shuffle(keys)
    total = len(items)
    train, tune, test = [], [], []
    for k in keys:
        if len(train) < parts[0] * total:
            train += groups[k]
        elif len(tune) < parts[1] * total:
            tune += groups[k]
        else:
            test += groups[k]
    return train, tune, test


def choose_threshold(legit_p, phish_p, max_fpr: float) -> tuple[float, dict]:
    legit_p, phish_p = np.asarray(legit_p), np.asarray(phish_p)
    best = None
    # never below 0.5; on equal recall prefer the HIGHER threshold (fewer false alarms
    # on kinds of mail that were not in the tune set)
    for t in np.arange(0.50, 0.991, 0.01):
        fpr = float((legit_p >= t).mean()) if len(legit_p) else 0.0
        rec = float((phish_p >= t).mean()) if len(phish_p) else 0.0
        if fpr <= max_fpr and (best is None or rec >= best[2]):
            best = (round(float(t), 2), fpr, rec)
    if best is None:  # cannot reach the target: take the lowest false-alarm threshold
        t = 0.99
        best = (t, float((legit_p >= t).mean()), float((phish_p >= t).mean()))
    return best[0], {"tune_fpr": round(best[1], 4), "tune_recall": round(best[2], 4)}


def engine_eval(legit: list, phish: list, limit_phish: int = 600) -> dict:
    """Run the whole engine (all layers) on held-out letters with the new model."""
    import importlib
    from . import model as model_mod
    from .message import from_eml
    from .scanner import analyze
    model_mod.classifier.text = importlib.import_module(".textmodel", __package__).TextModel()
    out = {}
    for name, items, folder in (("legit", legit, "legit"), ("phish", phish[:limit_phish], "phish")):
        verdicts = {}
        for it in items:
            try:
                with open(it["path"], "rb") as fh:
                    v = analyze(from_eml(fh.read()))["verdict"]
            except Exception:
                continue
            verdicts[v] = verdicts.get(v, 0) + 1
        n = sum(verdicts.values())
        flagged = n - verdicts.get("safe", 0)
        out[name] = {"n": n, "verdicts": verdicts, "flagged": flagged,
                     "flagged_rate": round(flagged / n, 4) if n else 0.0,
                     "phishing_or_malware": verdicts.get("phishing", 0) + verdicts.get("malware", 0)}
    return out


def train_modern(args):
    from sklearn.feature_extraction.text import TfidfTransformer
    from sklearn.linear_model import LogisticRegression

    print("Loading data")
    base_x, base_y, tw_x, tw_y, base_sources = load_base(args.base)
    print(f"  English base corpus {len(base_x):6d}  (Twente external test {len(tw_x)})"
          + ("" if base_x else f"  -- not found: {args.base}"))
    gen_x, gen_y, _ = load_local("ru_kz_generated.csv")
    nb_x, nb_y, _ = load_local("notebook_ru_kz.csv")
    test_x, test_y, test_lang = load_local("ru_kz_test.csv")
    print(f"  RU/KZ train        {len(gen_x) + len(nb_x):6d}  (hand-written test {len(test_x)})")

    legit, phish = [], []
    if args.eml_legit:
        print(f"  reading normal letters: {args.eml_legit}")
        legit = load_eml_dir(args.eml_legit)
        for it in legit:
            it["path"] = os.path.join(args.eml_legit, it["name"])
        print(f"  normal letters (your Inbox) {len(legit):6d}, senders: {len({i['group'] for i in legit})}")
    if args.eml_phish:
        print(f"  reading phishing letters: {args.eml_phish}")
        phish = load_eml_dir(args.eml_phish, limit=args.phish_limit)
        for it in phish:
            it["path"] = os.path.join(args.eml_phish, it["name"])
            it["group"] = it["name"]  # Phishing Pot: random split
        print(f"  phishing letters (Phishing Pot) {len(phish):6d}")
    if len(legit) < 100:
        print("\nНужно хотя бы 100 нормальных писем (--eml-legit). Сначала: python -m app.phishing.export_mailbox --count 800")
        sys.exit(1)
    if len(phish) < 100:
        print("\nНужно хотя бы 100 фишинговых писем (--eml-phish, папка Phishing Pot).")
        sys.exit(1)

    lg_tr, lg_tu, lg_te = split_by_group(legit, seed=args.seed)
    ph_tr, ph_tu, ph_te = split_by_group(phish, seed=args.seed)
    print(f"  split normal  : train {len(lg_tr)} / tune {len(lg_tu)} / test {len(lg_te)}")
    print(f"  split phishing: train {len(ph_tr)} / tune {len(ph_tu)} / test {len(ph_te)}")

    train_x = base_x + gen_x + nb_x + [i["text"] for i in lg_tr] + [i["text"] for i in ph_tr]
    train_y = np.array(base_y + gen_y + nb_y + [0] * len(lg_tr) + [1] * len(ph_tr))
    weights = np.array([1.0] * len(base_x) + [RU_KZ_WEIGHT] * (len(gen_x) + len(nb_x))
                       + [args.legit_weight] * len(lg_tr) + [1.0] * len(ph_tr))

    print(f"Vectorizing {len(train_x)} texts")
    vec = make_vectorizer()
    tfidf = TfidfTransformer(sublinear_tf=True)
    X = tfidf.fit_transform(vec.transform([normalize(t) for t in train_x]))
    print("Training logistic regression")
    clf = LogisticRegression(C=args.C, class_weight="balanced", max_iter=3000, solver="liblinear")
    clf.fit(X, train_y, sample_weight=weights)

    backup = MODEL_DIR + "_backup"
    if os.path.exists(WEIGHTS) and not os.path.exists(backup):
        import shutil
        shutil.copytree(MODEL_DIR, backup)
        print(f"  previous model saved to {backup} (to roll back: copy it back over model_data)")
    os.makedirs(MODEL_DIR, exist_ok=True)
    np.savez_compressed(WEIGHTS, coef=clf.coef_[0].astype(np.float32),
                        intercept=clf.intercept_.astype(np.float32), idf=tfidf.idf_.astype(np.float32))
    from .textmodel import TextModel
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump({"threshold": 0.5}, fh)
    model = TextModel()

    print("Choosing threshold on the tune part")
    threshold, tune_info = choose_threshold(model.proba([i["text"] for i in lg_tu]),
                                            model.proba([i["text"] for i in ph_tu]), args.max_fpr)
    print(f"  threshold = {threshold}  (tune: false alarms {tune_info['tune_fpr']:.1%}, recall {tune_info['tune_recall']:.1%})")

    report = {}
    te_x = [i["text"] for i in lg_te] + [i["text"] for i in ph_te]
    te_y = [0] * len(lg_te) + [1] * len(ph_te)
    report["modern_eml_test"] = metrics(te_y, model.proba(te_x), threshold)
    report["modern_eml_test"]["note"] = "ваша почта (по доменам отправителей) + Phishing Pot, не участвовали в обучении"
    if tw_x:
        report["english_twente_external"] = metrics(tw_y, model.proba(tw_x), threshold)
    if test_x:
        p = model.proba(test_x)
        report["ru_kz_handwritten"] = metrics(test_y, p, threshold)
        for lang in sorted(set(test_lang)):
            idx = [i for i, l in enumerate(test_lang) if l == lang]
            report[f"ru_kz_handwritten_{lang}"] = metrics([test_y[i] for i in idx], p[idx], threshold)

    headline = report["modern_eml_test"]
    config = {
        "model": "char n-gram TF-IDF + logistic regression",
        "version": datetime.now(timezone.utc).strftime("%Y%m%d-%H%M"),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold": threshold,
        "threshold_selection": {"max_fpr": args.max_fpr, **tune_info},
        "vectorizer": {k: (list(v) if isinstance(v, tuple) else v) for k, v in VECTORIZER_PARAMS.items()},
        "C": args.C,
        "ru_kz_sample_weight": RU_KZ_WEIGHT,
        "legit_eml_weight": args.legit_weight,
        "training_samples": {"english_base": len(base_x), "ru_kz": len(gen_x) + len(nb_x),
                             "your_inbox": len(lg_tr), "phishing_pot": len(ph_tr)},
        "english_sources": base_sources,
        "evaluation": report,
        "accuracy": headline.get("accuracy"),
        "recall": headline.get("recall"),
        "f1": headline.get("f1"),
        "false_positive_rate": headline.get("false_positive_rate"),
        "headline_test": "modern_eml_test",
    }
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)

    print("\nChecking the whole engine (rules + new model) on test letters")
    engine = engine_eval(lg_te, ph_te)
    config["evaluation"]["engine_test"] = engine
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)

    print("\n================ ИТОГ (пришли эти строки) ================")
    for name, m in report.items():
        if "accuracy" not in m:
            continue
        print(f"  {name:30s} n={m['n']:5d} acc={m['accuracy']:.3f} rec={m['recall']:.3f} "
              f"fpr={m['false_positive_rate']:.3f}")
    lg, ph = engine["legit"], engine["phish"]
    print(f"  ENGINE normal mail : {lg['flagged']}/{lg['n']} помечено ({lg['flagged_rate']:.1%}), "
          f"из них фишинг/вирус: {lg['phishing_or_malware']}  {lg['verdicts']}")
    print(f"  ENGINE phishing    : {ph['flagged']}/{ph['n']} поймано ({ph['flagged_rate']:.1%})  {ph['verdicts']}")
    print(f"  threshold={threshold}")
    print("===========================================================")
    print(f"Saved model to {MODEL_DIR}. Перезапустите Phantom (run.bat), затем «Перепроверить все письма».")


def main():
    parser = argparse.ArgumentParser(description="Train the Phantom offline phishing text model")
    parser.add_argument("--english-dir", help="folder with the English CSV corpora (phishing_dataset)")
    parser.add_argument("--C", type=float, default=4.0)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--eml-legit", help="folder with normal .eml letters (export_mailbox)")
    parser.add_argument("--eml-phish", help="folder with phishing .eml letters (Phishing Pot)")
    parser.add_argument("--base", default=BASE_CORPUS, help="compact English base corpus (.csv.gz)")
    parser.add_argument("--phish-limit", type=int, default=6000, help="max phishing letters to read")
    parser.add_argument("--legit-weight", type=float, default=3.0, help="sample weight of your normal letters")
    parser.add_argument("--max-fpr", type=float, default=0.02, help="allowed false alarms on normal mail (tune part)")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if args.eml_legit or args.eml_phish:
        return train_modern(args)

    from scipy.sparse import vstack
    from sklearn.feature_extraction.text import TfidfTransformer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split

    print("Loading data")
    en_x, en_y, en_sources = load_english(args.english_dir) if args.english_dir else ([], [], {})
    tw_x, tw_y = load_twente(args.english_dir) if args.english_dir else ([], [])
    gen_x, gen_y, _ = load_local("ru_kz_generated.csv")
    nb_x, nb_y, _ = load_local("notebook_ru_kz.csv")
    test_x, test_y, test_lang = load_local("ru_kz_test.csv")
    print(f"  RU/KZ generated   {len(gen_x):6d}\n  RU/KZ notebook    {len(nb_x):6d}\n  RU/KZ test        {len(test_x):6d}")

    if en_x:
        en_tr_x, en_te_x, en_tr_y, en_te_y = train_test_split(en_x, en_y, test_size=0.2, random_state=42, stratify=en_y)
    else:
        en_tr_x, en_te_x, en_tr_y, en_te_y = [], [], [], []

    train_x = en_tr_x + gen_x + nb_x
    train_y = np.array(en_tr_y + gen_y + nb_y)
    weights = np.array([1.0] * len(en_tr_x) + [RU_KZ_WEIGHT] * (len(gen_x) + len(nb_x)))

    print(f"Vectorizing {len(train_x)} texts")
    vec = make_vectorizer()
    tfidf = TfidfTransformer(sublinear_tf=True)
    X = tfidf.fit_transform(vec.transform([normalize(t) for t in train_x]))

    print("Training logistic regression")
    clf = LogisticRegression(C=args.C, class_weight="balanced", max_iter=3000, solver="liblinear")
    clf.fit(X, train_y, sample_weight=weights)

    os.makedirs(MODEL_DIR, exist_ok=True)
    np.savez_compressed(WEIGHTS, coef=clf.coef_[0].astype(np.float32),
                        intercept=clf.intercept_.astype(np.float32), idf=tfidf.idf_.astype(np.float32))

    # evaluate through the same inference code the server uses
    from .textmodel import TextModel
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump({"threshold": args.threshold}, fh)
    model = TextModel()

    report = {}
    if en_te_x:
        report["english_holdout"] = metrics(en_te_y, model.proba(en_te_x), args.threshold)
    if tw_x:
        report["english_twente_external"] = metrics(tw_y, model.proba(tw_x), args.threshold)
    if test_x:
        p = model.proba(test_x)
        report["ru_kz_handwritten"] = metrics(test_y, p, args.threshold)
        for lang in sorted(set(test_lang)):
            idx = [i for i, l in enumerate(test_lang) if l == lang]
            report[f"ru_kz_handwritten_{lang}"] = metrics([test_y[i] for i in idx], p[idx], args.threshold)

    headline = report.get("ru_kz_handwritten") or report.get("english_holdout") or {}
    config = {
        "model": "char n-gram TF-IDF + logistic regression",
        "version": datetime.now(timezone.utc).strftime("%Y%m%d-%H%M"),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold": args.threshold,
        "vectorizer": {k: (list(v) if isinstance(v, tuple) else v) for k, v in VECTORIZER_PARAMS.items()},
        "C": args.C,
        "ru_kz_sample_weight": RU_KZ_WEIGHT,
        "training_samples": {"english": len(en_tr_x), "ru_kz_generated": len(gen_x), "ru_kz_notebook": len(nb_x)},
        "english_sources": en_sources,
        "evaluation": report,
        # headline numbers shown on the phishing page
        "accuracy": headline.get("accuracy"),
        "recall": headline.get("recall"),
        "f1": headline.get("f1"),
        "headline_test": "ru_kz_handwritten" if "ru_kz_handwritten" in report else "english_holdout",
    }
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)

    print("\nEvaluation")
    for name, m in report.items():
        if "accuracy" not in m:
            continue
        print(f"  {name:30s} n={m['n']:5d} acc={m['accuracy']:.3f} prec={m['precision']:.3f} "
              f"rec={m['recall']:.3f} f1={m['f1']:.3f} fpr={m['false_positive_rate']:.3f}")
    print(f"\nSaved model to {MODEL_DIR}")


if __name__ == "__main__":
    main()
