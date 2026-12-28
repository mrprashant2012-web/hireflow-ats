"""CPU-only retrieval for structured interviews. Models stay in the function."""

import array
import json
import math
import re
import struct
import unicodedata
from functools import lru_cache
from pathlib import Path

MODEL = Path(__file__).parent / "model"


@lru_cache(maxsize=1)
def parameters():
    vocab = json.loads((MODEL / "tokenizer.json").read_text())["model"]["vocab"]
    weights = array.array("f")
    with (MODEL / "model.safetensors").open("rb") as f:
        length = struct.unpack("<Q", f.read(8))[0]
        meta = json.loads(f.read(length))["embeddings"]
        assert meta["shape"] == [len(vocab), 64] and meta["dtype"] == "F32"
        weights.fromfile(f, len(vocab) * 64)
    return vocab, weights


def vector(text):
    # WordPiece and normalized mean pooling for the 64-dimensional Potion model.
    vocab, weights = parameters()
    text = "".join(
        c
        for c in unicodedata.normalize("NFD", text[:2800].lower())
        if not unicodedata.combining(c)
    )
    sums = [0.0] * 64
    for token in re.findall(r"\w+|[^\w\s]", text)[:360]:
        if len(token) > 64:
            continue
        i = 0
        while i < len(token):
            end = len(token)
            while end > i:
                ident = vocab.get(("##" if i else "") + token[i:end])
                if ident is not None:
                    break
                end -= 1
            if i == end:
                break
            base = ident * 64
            for k in range(64):
                sums[k] += weights[base + k]
            i = end
    norm = math.sqrt(sum(x * x for x in sums)) or 1
    return [x / norm for x in sums]


def similarity(x, y):
    return sum(a * b for a, b in zip(x, y))


INTERVIEW = [
    (
        "collaboration colleagues team working together leadership managed coworkers",
        "How did you divide responsibilities, and which part did you personally own?",
    ),
    (
        "problem issue error bug failed mistake obstacle challenge",
        "How did you identify the root cause, and what did you change to prevent it happening again?",
    ),
    (
        "customer complaint client unhappy conflict disagreement communication",
        "What did the other person need, and how did you check that your response helped?",
    ),
    (
        "revenue business sales marketing increase conversion percent profit money growth",
        "How did you measure the change and separate the effect of your own work from other factors?",
    ),
    (
        "deadline schedule late time priority pressure limited resources budget",
        "Which trade-off did you make to meet the deadline, and how did you explain it?",
    ),
    (
        "software programming engineering design building implementation architecture",
        "Which other solution did you consider, and how did you test the one you chose?",
    ),
    (
        "data analysis dashboard research insights reporting metrics",
        "What did you do to check the reliability of your data before acting on it?",
    ),
    (
        "learning training skill course experience knowledge new",
        "Give an example of applying that learning in a real task. What changed?",
    ),
    (
        "worked delivered project tasks responsibility process",
        "Walk me through one specific decision you made. What happened as a result?",
    ),
]
ROLEPLAY = [
    (
        "apology sorry empathy understand customer frustration",
        "I appreciate that, but I still need a solution. What can you do for me today?",
    ),
    (
        "price discount refund cost money budget payment",
        "How would that affect the overall cost, and what alternatives can you offer?",
    ),
    (
        "time deadline wait late delivery schedule",
        "That timeline is difficult for me. Is there an earlier milestone we can agree on?",
    ),
    (
        "escalate manager team supervisor specialist help",
        "I have already spoken to several people. How will you make sure someone takes ownership?",
    ),
    (
        "question clarify information details needs discovery",
        "My main concern is reliability. How can I verify the solution before agreeing?",
    ),
    (
        "solution next steps proposal decision choice plan",
        "What would you do if that plan didn’t work? Please explain the next step.",
    ),
]


def followup(kind, answer, used):
    bank = ROLEPLAY if kind == "role" else INTERVIEW
    query = vector(answer)
    choices = [
        (similarity(query, vector(topic)), question)
        for topic, question in bank
        if question not in used
    ]
    return max(choices)[1]


def cv_review(criteria, profile, text=""):
    """AI retrieves work evidence. Only explicit terms contribute to coverage."""
    terms = list(
        dict.fromkeys(t.strip() for t in re.split(r"[,\n;]", criteria) if t.strip())
    )[:25]
    profile_text = "\n".join(
        profile.get(k, "") for k in ("skills", "designation", "education", "experience")
    )
    private = re.compile(
        r"@|https?://|www\.|\d{7,}|\b(?:age|gender|born|birthday|dob|birth|married|marital|religion|salary|pay|ctc|lpa|nationality|race|caste|disability|address|phone|references|passport|visa)\b",
        re.I,
    )
    pieces = []
    for source, body in (("Profile", profile_text), ("Resume", text[:85000])):
        for line in re.split(r"[\r\n•|]+|(?<=[.!?])\s+", body):
            line = " ".join(line.split())[:350]
            if len(line) < 2 or private.search(line):
                continue
            pieces.append((source, line))
    skill_list = [
        s.strip()
        for s in re.split(r"[,;|\n]", profile.get("skills", ""))
        if 1 < len(s.strip()) < 65 and not private.search(s)
    ]
    # Give the model short phrases as well as complete experience statements.
    phrases = [("Profile", w) for w in skill_list[:50]] + [
        pair for pair in pieces if len(pair[1].split()) >= 3
    ][:110]
    vectors = [(src, line, vector(line)) for src, line in phrases]
    results = []
    for term in terms:
        pattern = re.compile(r"(?<!\w)" + re.escape(term) + r"(?!\w)", re.I)
        v = vector(term)
        exact = [(src, line) for src, line in pieces if pattern.search(line)]
        related = ""
        evidence = ""
        origin = ""
        if exact:
            origin, evidence = max(
                exact[:30],
                key=lambda pair: (
                    int(len(pair[1].split()) > 3),
                    similarity(v, vector(pair[1])),
                ),
            )
        elif vectors:
            value, src, hint = max(
                (similarity(v, w), src, line) for src, line, w in vectors
            )
            if value >= 0.56:
                related = hint
                origin = src
        results.append(
            dict(
                term=term,
                matched=bool(exact),
                related=related,
                evidence=evidence,
                origin=origin,
            )
        )
    hits = sum(r["matched"] for r in results)
    missing = [r for r in results if not r["matched"]]
    prompts = [
        f"Can you walk us through an example of using {r['term']} and how you checked the result?"
        for r in missing[:3]
    ]
    return {
        "criteria": results,
        "source": "Resume and profile" if text.strip() else "Profile only",
        "prompts": prompts,
        "version": 2,
    }, round(10 * hits / len(results), 1)