"""Deep on-page inspection used by the crawler. Pure functions, no network."""
import re
from collections import Counter

STOP = set("""a about after all also am an and any are as at be because been but by can could did do does for from get
had has have he her here his how i if in into is it its just like may me more most my no not of on one only or our
out over she so some such than that the their them then there these they this to too up us very was we were what
when where which who why will with would you your""".split())
WORD = re.compile(r"[^\W_]+(?:['’-][^\W_]+)*")
GENERIC = {"click here", "here", "read more", "more", "learn more", "link", "this", "view", "details", "know more"}


def phrases(words: list[str], n: int, top: int = 8) -> list[list]:
    counts = Counter()
    for i in range(len(words) - n + 1):
        gram = words[i:i + n]
        if gram[0] in STOP or gram[-1] in STOP or any(len(w) < 2 for w in gram):
            continue
        counts[" ".join(gram)] += 1
    total = max(len(words), 1)
    return [[k, v, round(v * n * 100 / total, 2)] for k, v in counts.most_common(top) if n == 1 or v > 1]


def headings(tree) -> tuple[list, list[str]]:
    outline, problems, last = [], [], 0
    for node in tree.css("h1,h2,h3,h4,h5,h6"):
        level, text = int(node.tag[1]), " ".join(node.text(separator=" ", strip=True).split())
        outline.append([level, text[:140]])
        if not text:
            problems.append("Empty heading")
        if last and level > last + 1:
            problems.append("Heading level skipped")
        last = level
    if outline and outline[0][0] != 1:
        problems.append("First heading is not an H1")
    return outline[:80], sorted(set(problems))


def reading(text: str, words: int) -> dict:
    sentences = [s for s in re.split(r"[.!?।]+(?:\s|$)", text) if len(s.split()) > 2]
    lengths = [len(s.split()) for s in sentences]
    return {"sentences": len(sentences),
            "avg_sentence": round(sum(lengths) / len(lengths), 1) if lengths else 0,
            "long_sentences": sum(1 for n in lengths if n > 25),
            "minutes": max(1, round(words / 220)) if words else 0}
