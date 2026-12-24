"""Vectorisation des regles (lot A).

Modele de reference : sentence-transformers all-MiniLM-L6-v2 (384 dimensions, CPU).
Si le modele n'est pas disponible hors ligne et que config.embedding.allow_fallback
est vrai, un encodeur a hachage deterministe de meme dimension est utilise. Le nom
de l'encodeur reellement utilise est expose par encoder_id() et consigne au manifeste :
aucun chiffre ne doit etre publie sans ce nom.
"""
from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache

from rag.config import load_config

DIM = 384
_TOKEN = re.compile(r"[a-z0-9_.]+")


class HashingEncoder:
    """Repli deterministe : sac de mots + n-grammes de caracteres haches en 384 dim."""
    name = "hashing-384-fallback@v1"

    def __init__(self, dim: int = DIM):
        self.dim = dim

    def _features(self, text: str):
        toks = _TOKEN.findall(text.lower())
        for t in toks:
            yield "w:" + t, 1.0
            padded = f"#{t}#"
            for n in (3, 4):
                for i in range(len(padded) - n + 1):
                    yield "c:" + padded[i:i + n], 0.5
        for a, b in zip(toks, toks[1:]):
            yield f"b:{a}_{b}", 0.7

    def encode_one(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for feat, w in self._features(text):
            h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "little")
            v[h % self.dim] += w if (h >> 40) & 1 else -w
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def encode(self, texts: list[str]) -> list[list[float]]:
        return [self.encode_one(t) for t in texts]


class MiniLMEncoder:
    def __init__(self, model: str, revision: str):
        from sentence_transformers import SentenceTransformer  # import tardif : make test sans modele
        self._m = SentenceTransformer(model, revision=revision, device="cpu")
        self.name = f"{model.split('/')[-1]}@{revision}"

    def encode(self, texts: list[str]) -> list[list[float]]:
        vecs = self._m.encode(texts, batch_size=64, normalize_embeddings=True,
                              show_progress_bar=False)
        return [v.tolist() for v in vecs]


@lru_cache(maxsize=1)
def get_encoder():
    cfg = load_config()["embedding"]
    try:
        return MiniLMEncoder(cfg["model"], cfg.get("revision", "main"))
    except Exception:  # modele absent, pas de reseau : repli documente
        if not cfg.get("allow_fallback", False):
            raise
        return HashingEncoder(cfg.get("dim", DIM))


def encoder_id() -> str:
    """Nom + revision de l'encodeur reellement utilise (pour le manifeste)."""
    return get_encoder().name


def encode(texts: list[str]) -> list[list[float]]:
    """Encode une liste de textes en vecteurs normalises de 384 dimensions."""
    return get_encoder().encode(list(texts))
