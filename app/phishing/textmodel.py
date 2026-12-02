"""Offline text classifier: character n-gram TF-IDF + logistic regression.

Stored as plain numpy arrays (no pickle), so it loads on any scikit-learn /
Python version and needs no internet. Training: app/phishing/train.py.
"""
import json
import os
import re

import numpy as np

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model_data")
WEIGHTS = os.path.join(MODEL_DIR, "tfidf_lr.npz")
CONFIG = os.path.join(MODEL_DIR, "config.json")

VECTORIZER_PARAMS = dict(analyzer="char_wb", ngram_range=(3, 5), n_features=2 ** 19,
                         alternate_sign=False, norm=None, lowercase=False)

_TAG = re.compile(r"<[^>]+>")
_URL = re.compile(r"(?:https?://|www\.)\S+|\b[\w-]+(?:\.[\w-]+)*\.(?:kz|ru|com|net|org|top|xyz|site|online|info|shop|live|click|icu|buzz|cfd)\b\S*", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_DIGITS = re.compile(r"\d")
_SPACE = re.compile(r"\s+")


def normalize(text: str) -> str:
    text = _TAG.sub(" ", str(text or ""))
    text = _EMAIL.sub(" emailtoken ", text)
    text = _URL.sub(" urltoken ", text)
    text = _DIGITS.sub("0", text.lower())
    return _SPACE.sub(" ", text).strip()[:3000]


WORD_VECTORIZER_PARAMS = dict(analyzer="word", ngram_range=(1, 2), n_features=2 ** 18,
                              alternate_sign=False, norm=None, lowercase=False,
                              token_pattern=r"(?u)\b\w\w+\b")


def make_vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer
    return HashingVectorizer(**VECTORIZER_PARAMS)


def make_word_vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer
    return HashingVectorizer(**WORD_VECTORIZER_PARAMS)


class TextModel:
    def __init__(self, model_dir: str | None = None):
        self.ready = False
        self.config: dict = {}
        self._vec = None
        self._wvec = None
        weights = os.path.join(model_dir, "tfidf_lr.npz") if model_dir else WEIGHTS
        config = os.path.join(model_dir, "config.json") if model_dir else CONFIG
        try:
            data = np.load(weights)
            self.coef = data["coef"].astype(np.float32)
            self.intercept = float(data["intercept"][0])
            self.idf = data["idf"].astype(np.float32)
            with open(config, "r", encoding="utf-8") as fh:
                self.config = json.load(fh)
            self._vec = make_vectorizer()
            if self.config.get("word_ngrams"):
                self._wvec = make_word_vectorizer()
            self.ready = True
        except Exception:
            self.ready = False

    def proba(self, texts: list[str]) -> np.ndarray:
        from sklearn.preprocessing import normalize as l2
        norm = [normalize(t) for t in texts]
        X = self._vec.transform(norm)
        if self._wvec is not None:
            from scipy.sparse import hstack
            X = hstack([X, self._wvec.transform(norm)]).tocsr()
        X.data = np.log(X.data) + 1.0  # sublinear tf, same as TfidfTransformer
        X = l2(X.multiply(self.idf).tocsr())
        z = X @ self.coef + self.intercept
        return 1.0 / (1.0 + np.exp(-np.asarray(z).ravel()))

    def predict(self, text: str) -> dict | None:
        if not self.ready or not (text or "").strip():
            return None
        score = float(self.proba([text])[0])
        threshold = float(self.config.get("threshold", 0.5))
        return {"label": "phishing" if score >= threshold else "clean", "score": round(score, 4),
                "model": "TF-IDF + LogReg (офлайн)", "threshold": threshold}
