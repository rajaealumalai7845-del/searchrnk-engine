"""SearchRNK engine v5: async crawler and SEO checks, streamed as NDJSON.

The crawler identifies itself, obeys robots.txt and slows down when a site asks it to.
It does not try to get past bot protection: blocked pages are reported as blocked.
"""
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import socket
import time
from collections import Counter, defaultdict, deque
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from selectolax.lexbor import LexborHTMLParser as HTMLParser

import deep

BOT_NAME = "SearchRNKBot"
USER_AGENT = os.getenv("USER_AGENT", f"Mozilla/5.0 (compatible; {BOT_NAME}/5.0; +https://seolanding.pages.dev)")
ORIGIN_REGEX = os.getenv("ALLOW_ORIGIN_REGEX", r"https://([a-z0-9-]+\.)?(seolanding\.pages\.dev|searchrnk\.com)")
EXTRA_ORIGINS = [o.strip().rstrip("/") for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
ALLOW_PRIVATE = os.getenv("ALLOW_PRIVATE_HOSTS") == "1"  # local testing only

MAX_PAGES_CAP = 300
MAX_BYTES = 2_500_000
WORKERS = 6
MAX_JOBS = int(os.getenv("MAX_JOBS", "3"))
AUDIT_SECONDS = 240
SKIP_EXT = re.compile(r"\.(jpe?g|png|gif|webp|avif|svg|ico|css|js|mjs|pdf|zip|gz|mp4|mp3|woff2?|ttf|xml|json|txt)$", re.I)

app = FastAPI(title="SearchRNK Engine", version="5.0.0")
app.add_middleware(CORSMiddleware, allow_origins=EXTRA_ORIGINS, allow_origin_regex=ORIGIN_REGEX,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

jobs = asyncio.Semaphore(MAX_JOBS)
hits: dict[str, deque] = defaultdict(deque)


def rate_limit(request: Request, limit: int = 10, window: int = 60):
    ip = (request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
          or (request.client.host if request.client else "?"))
    q, now = hits[ip], time.monotonic()
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Too many requests. Please wait a minute.")
    q.append(now)
    if len(hits) > 5000:
        hits.clear()


# ---------------------------------------------------------------- safe fetching
async def check_public(url: str):
    """Refuse anything that is not a public web address (SSRF protection)."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username:
        raise ValueError("Only public http/https addresses are allowed")
    if ALLOW_PRIVATE:
        return
    if p.port not in (None, 80, 443):
        raise ValueError("Only ports 80 and 443 are allowed")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(p.hostname, p.port or 443, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError("That domain could not be found")
    if any(not ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos):
        raise ValueError("Private network addresses are not allowed")


def new_client():
    return httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                 "Accept-Language": "en;q=0.9"},
        timeout=httpx.Timeout(12.0, connect=6.0), follow_redirects=False,
        limits=httpx.Limits(max_connections=WORKERS * 2))


async def fetch(client: httpx.AsyncClient, url: str) -> dict:
    """GET with a checked redirect chain and a size cap. Never raises."""
    chain, start, current = [], time.monotonic(), url
    try:
        for _ in range(6):
            await check_public(current)
            async with client.stream("GET", current) as r:
                if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                    chain.append({"url": current, "status": r.status_code})
                    current = urljoin(current, r.headers["location"])
                    continue
                body = bytearray()
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        break
                return {"url": url, "final": current, "status": r.status_code, "chain": chain,
                        "ms": int((time.monotonic() - start) * 1000), "bytes": len(body),
                        "headers": r.headers, "text": bytes(body).decode(r.encoding or "utf-8", "replace")}
        error = "Too many redirects"
    except ValueError as e:
        error = str(e)
    except (httpx.HTTPError, LookupError) as e:
        error = type(e).__name__
    return {"url": url, "final": current, "status": 0, "chain": chain, "ms": int((time.monotonic() - start) * 1000),
            "bytes": 0, "headers": {}, "text": "", "error": error}


def block_reason(res: dict) -> str | None:
    head = res["text"][:6000].lower()
    challenge = any(s in head for s in ("just a moment...", "cf-challenge", "captcha-delivery", "px-captcha",
                                        "<title>access denied"))
    if res["status"] in (401, 403, 429) or (res["status"] == 503 and challenge):
        return f"HTTP {res['status']}"
    if challenge and len(res["text"]) < 60000:
        return "Bot-check page"
    return None


# ---------------------------------------------------------------- page analysis
def normalise(url: str) -> str:
    p = urlsplit(urldefrag(url)[0])
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))


def site_key(url: str) -> str:
    return (urlsplit(url).hostname or "").removeprefix("www.")


def analyse(res: dict) -> dict:
    tree = HTMLParser(res["text"])

    def attr(selector, name):
        node = tree.css_first(selector)
        return ((node.attributes.get(name) or "").strip() if node else "")

    title_node = tree.css_first("head title") or tree.css_first("title")
    title = title_node.text(strip=True) if title_node else ""
    h1 = [n.text(separator=" ", strip=True) for n in tree.css("h1")]
    images = tree.css("img")
    canonical = attr('link[rel="canonical"]', "href")
    robots = (attr('meta[name="robots"]', "content") + " " + res["headers"].get("x-robots-tag", "")).lower()
    links, external = set(), 0
    anchors, generic, externals, nofollow = {}, 0, [], 0
    base = attr("base", "href")
    base = urljoin(res["final"], base) if base else res["final"]
    for a in tree.css("a[href]"):
        href = (a.attributes.get("href") or "").strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        try:
            link = normalise(urljoin(base, href))
            label = " ".join(a.text(separator=" ", strip=True).split())
            if not label:
                img = a.css_first("img[alt]")
                label = (img.attributes.get("alt") if img else a.attributes.get("aria-label")) or ""
            if label.lower().strip(" .→»>") in deep.GENERIC or not label:
                generic += 1
            nofollow += "nofollow" in (a.attributes.get("rel") or "")
            if site_key(link) == site_key(res["final"]):
                links.add(link)
                anchors.setdefault(link, label[:80])
            else:
                external += 1
                if len(externals) < 30:
                    externals.append(link)
        except ValueError:
            continue
    page = {
        "title": title, "description": attr('meta[name="description"]', "content"),
        "h1": h1[:3], "h1_count": len(h1), "h2_count": len(tree.css("h2")),
        "canonical": urljoin(base, canonical) if canonical else "",
        "noindex": "noindex" in robots, "lang": attr("html", "lang"),
        "viewport": bool(tree.css_first('meta[name="viewport"]')),
        "og": bool(tree.css_first('meta[property="og:title"]')),
        "schema": len(tree.css('script[type="application/ld+json"]')),
        "images": len(images), "missing_alt": sum(1 for i in images if "alt" not in i.attributes),
        "external_links": external, "internal_links": len(links),
    }
    schema_types = []
    for node in tree.css('script[type="application/ld+json"]'):
        schema_types += re.findall(r'"@type"\s*:\s*"([A-Za-z]+)"', node.text()[:20000])
    headers = res["headers"]
    scripts = len(tree.css("script[src]"))
    secure = res["final"].startswith("https://")
    mixed = len(tree.css('img[src^="http://"],script[src^="http://"],iframe[src^="http://"],link[rel="stylesheet"][href^="http://"]')) if secure else 0
    page |= {
        "schema_types": list(dict.fromkeys(schema_types))[:15],
        "social": {"og:title": attr('meta[property="og:title"]', "content"),
                   "og:description": attr('meta[property="og:description"]', "content"),
                   "og:image": attr('meta[property="og:image"]', "content"),
                   "twitter:card": attr('meta[name="twitter:card"]', "content")},
        "missing_alt_src": [(i.attributes.get("src") or "")[:200] for i in images if "alt" not in i.attributes][:10],
        "unsized_images": sum(1 for i in images if not (i.attributes.get("width") and i.attributes.get("height"))),
        "outline": None, "heading_problems": [], "generic_links": generic, "nofollow_links": nofollow,
        "external_list": externals, "scripts": scripts, "mixed_content": mixed, "https": secure,
        "compressed": bool(headers.get("content-encoding")), "cache_control": headers.get("cache-control", ""),
        "hsts": bool(headers.get("strict-transport-security")),
    }
    page["outline"], page["heading_problems"] = deep.headings(tree)
    for node in tree.css("script,style,noscript,template,svg"):
        node.decompose()
    text = tree.body.text(separator=" ", strip=True) if tree.body else ""
    tokens = [w.lower() for w in deep.WORD.findall(text)]
    page["words"] = len(tokens)
    page["text_ratio"] = round(len(text) * 100 / max(len(res["text"]), 1), 1)
    page["keywords"] = {str(n): deep.phrases(tokens, n) for n in (1, 2, 3)}
    page["reading"] = deep.reading(text, len(tokens))
    page["needs_js"] = len(tokens) < 50 and scripts > 0
    page["content_hash"] = hashlib.sha1(" ".join(tokens).encode()).hexdigest()[:16] if len(tokens) >= 50 else ""
    page["links"] = [[u, t] for u, t in list(anchors.items())[:150]]
    page["_links"] = links
    page["_text"] = text[:200_000]
    return page


def issues_for(res: dict, p: dict) -> list[tuple[str, str]]:
    """(severity, message) pairs. Severity: high, medium or low."""
    out = []
    if not p["title"]: out.append(("high", "Missing title tag"))
    elif len(p["title"]) > 60: out.append(("low", "Title longer than 60 characters"))
    elif len(p["title"]) < 30: out.append(("low", "Title shorter than 30 characters"))
    if not p["description"]: out.append(("medium", "Missing meta description"))
    elif len(p["description"]) > 160: out.append(("low", "Meta description longer than 160 characters"))
    if p["h1_count"] == 0: out.append(("medium", "No H1 heading"))
    elif p["h1_count"] > 1: out.append(("low", "More than one H1"))
    if not p["canonical"]: out.append(("low", "No canonical tag"))
    elif normalise(p["canonical"]) != normalise(res["final"]):
        out.append(("medium", "Canonical points to another URL"))
    if p["noindex"]: out.append(("high", "Page is set to noindex"))
    if p["missing_alt"]: out.append(("low", "Images without alt text"))
    if not p["viewport"]: out.append(("medium", "No mobile viewport tag"))
    if not p["lang"]: out.append(("low", "No language set on <html>"))
    if p["words"] < 200: out.append(("low", "Thin content (under 200 words)"))
    if res["ms"] > 2000: out.append(("medium", "Server response over 2 seconds"))
    if len(res["chain"]) > 1: out.append(("medium", "Redirect chain"))
    out += [("low", x) for x in p["heading_problems"]]
    if p["needs_js"]: out.append(("high", "Content seems to need JavaScript to appear"))
    if p["mixed_content"]: out.append(("medium", "Insecure (http) files on a secure page"))
    if not p["https"]: out.append(("high", "Page is not served over HTTPS"))
    if not p["schema"]: out.append(("low", "No structured data"))
    if not p["social"]["og:title"] or not p["social"]["og:image"]: out.append(("low", "Incomplete social sharing tags"))
    if p["generic_links"]: out.append(("low", "Links with empty or generic text"))
    if not p["compressed"] and res["bytes"] > 20000: out.append(("low", "HTML is not compressed"))
    path = urlsplit(res["final"]).path
    if len(res["final"]) > 115 or "_" in path or path != path.lower(): out.append(("low", "URL is long or uses capitals or underscores"))
    return out


def clean_url(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    return normalise(raw)


# ---------------------------------------------------------------- crawler
async def load_robots(client, root):
    res = await fetch(client, urljoin(root, "/robots.txt"))
    rp = RobotFileParser()
    rp.parse(res["text"].splitlines() if res["status"] == 200 else [])
    return rp, res["status"] == 200


async def sitemap_urls(client, root, rp, limit):
    queue = list(rp.site_maps() or [urljoin(root, "/sitemap.xml")])[:5]
    found, seen = [], set()
    while queue and len(seen) < 8 and len(found) < limit:
        sm = queue.pop(0)
        if sm in seen or site_key(sm) != site_key(root):
            continue
        seen.add(sm)
        res = await fetch(client, sm)
        if res["status"] != 200:
            continue
        locs = [l.replace("&amp;", "&") for l in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", res["text"])]
        if "<sitemapindex" in res["text"]:
            queue += locs
        else:
            found += [normalise(l) for l in locs if site_key(l) == site_key(root)]
    return list(dict.fromkeys(found))[:limit]


async def crawl(start_url: str, max_pages: int):
    """Async generator of events. Closing it (client leaves) cancels all work."""
    async with new_client() as client:
        first = await fetch(client, start_url)
        if first["status"] == 0:
            yield {"type": "error", "message": f"Could not reach the site: {first['error']}"}
            return
        if reason := block_reason(first):
            yield {"type": "error", "blocked": True, "message":
                   f"The site blocked the crawler ({reason}). Allow '{BOT_NAME}' in its firewall, then run again."}
            return
        root = first["final"]
        rp, has_robots = await load_robots(client, root)
        if not rp.can_fetch(BOT_NAME, root):
            yield {"type": "error", "message": "robots.txt does not allow crawling this address."}
            return
        from_map = await sitemap_urls(client, root, rp, max_pages * 2)
        yield {"type": "start", "root": root, "robots": has_robots, "sitemap_urls": len(from_map), "limit": max_pages}

        queue: asyncio.Queue = asyncio.Queue()
        results: asyncio.Queue = asyncio.Queue()
        seen: set[str] = set()
        linked: set[str] = set()
        delay = float(rp.crawl_delay(BOT_NAME) or 0)
        state = {"delay": min(delay, 5.0), "next": 0.0}
        gate = asyncio.Lock()

        def enqueue(url, source):
            if url in seen or len(seen) >= max_pages or SKIP_EXT.search(urlsplit(url).path):
                return
            if not rp.can_fetch(BOT_NAME, url):
                return
            seen.add(url)
            queue.put_nowait((url, source))

        enqueue(root, "")
        for u in from_map:
            enqueue(u, "sitemap")

        async def worker():
            while True:
                url, source = await queue.get()
                try:
                    async with gate:  # polite pacing shared by all workers
                        wait = state["next"] - time.monotonic()
                        if wait > 0:
                            await asyncio.sleep(wait)
                        state["next"] = time.monotonic() + state["delay"]
                    res = await fetch(client, url)
                    if res.get("error") in ("ConnectTimeout", "ReadTimeout", "ConnectError", "ReadError", "RemoteProtocolError") or res["status"] in (500, 502, 504):
                        await asyncio.sleep(1.5)  # one polite retry for temporary failures
                        res = await fetch(client, url)
                    if res["status"] in (429, 503):
                        ra = res["headers"].get("retry-after", "")
                        state["delay"] = min(max(state["delay"] * 2, 1.0), 8.0)
                        await asyncio.sleep(min(float(ra), 15) if ra.isdigit() else state["delay"])
                        res = await fetch(client, url)
                    page = None
                    blocked = block_reason(res)
                    is_html = "html" in res["headers"].get("content-type", "")
                    if res["status"] == 200 and is_html and not blocked and site_key(res["final"]) == site_key(root):
                        page = await asyncio.to_thread(analyse, res)
                        for link in page["_links"]:
                            linked.add(link)
                            enqueue(link, res["final"])
                    await results.put((res, page, blocked, source))
                except Exception as e:  # one bad page must not stop the audit
                    await results.put(({"url": url, "final": url, "status": 0, "chain": [], "ms": 0, "bytes": 0,
                                        "error": type(e).__name__}, None, None, source))
                finally:
                    queue.task_done()

        tasks = [asyncio.create_task(worker()) for _ in range(WORKERS)]
        done_all = asyncio.create_task(queue.join())
        pages, counts, titles, descs = [], Counter(), defaultdict(list), defaultdict(list)
        deadline, truncated = time.monotonic() + AUDIT_SECONDS, False
        try:
            while not (done_all.done() and results.empty()):
                if time.monotonic() > deadline:
                    truncated = True
                    break
                try:
                    res, page, blocked, source = await asyncio.wait_for(results.get(), 1.0)
                except asyncio.TimeoutError:
                    continue
                found = []
                if blocked: found.append(("medium", f"Blocked to our crawler ({blocked})"))
                elif res["status"] == 0: found.append(("high", f"Request failed: {res.get('error')}"))
                elif res["status"] >= 400: found.append(("high", f"Broken page (HTTP {res['status']})"))
                if page:
                    found += issues_for(res, page)
                    if page["title"]: titles[page["title"]].append(res["final"])
                    if page["description"]: descs[page["description"]].append(res["final"])
                for item in found:
                    counts[item] += 1
                item = {"type": "page", "url": res["url"], "final": res["final"], "status": res["status"],
                        "ms": res["ms"], "bytes": res["bytes"], "redirects": len(res["chain"]), "from": source,
                        "blocked": bool(blocked), "issues": [{"level": a, "text": b} for a, b in found],
                        "queued": len(seen)}
                if page:
                    item |= {k: v for k, v in page.items() if not k.startswith("_")}
                pages.append(item)
                yield item
        finally:
            done_all.cancel()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, done_all, return_exceptions=True)

        hashes = Counter(p["content_hash"] for p in pages if p.get("content_hash"))
        if same := sum(n for n in hashes.values() if n > 1):
            counts[("medium", "Duplicate page content")] += same
        for groups, label in ((titles, "Duplicate title"), (descs, "Duplicate meta description")):
            n = sum(len(v) for v in groups.values() if len(v) > 1)
            if n:
                counts[("medium", label)] += n
        orphans = [u for u in from_map if u in seen and u not in linked and u != root] if not truncated else []
        if orphans:
            counts[("low", "In sitemap but not linked from any crawled page")] += len(orphans)
        total = max(len(pages), 1)
        weight = {"high": 10, "medium": 4, "low": 1}
        penalty = sum(weight[lvl] * min(n / total, 1) for (lvl, _), n in counts.items())
        summary = sorted(({"level": l, "text": t, "pages": n} for (l, t), n in counts.items()),
                         key=lambda x: (-weight[x["level"]], -x["pages"]))
        ok = [p for p in pages if p["status"] == 200]
        yield {"type": "done", "pages": len(pages), "ok": len(ok),
               "broken": sum(1 for p in pages if p["status"] >= 400 and not p["blocked"]),
               "blocked": sum(1 for p in pages if p["blocked"]),
               "avg_ms": int(sum(p["ms"] for p in ok) / len(ok)) if ok else 0,
               "score": max(0, round(100 - penalty * 2)) if ok else None,
               "summary": summary, "orphans": orphans[:50],
               "truncated": truncated or len(seen) >= max_pages}


# ---------------------------------------------------------------- API
class AuditRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    max_pages: int = Field(100, ge=1, le=MAX_PAGES_CAP)


class CompareRequest(BaseModel):
    keyword: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=3, max_length=2048)
    competitors: list[str] = Field(min_length=1, max_length=4)


@app.get("/health")
async def health():
    return {"status": "ok", "version": app.version, "pagespeed": bool(os.getenv("PAGESPEED_API_KEY"))}


@app.post("/api/audit")
async def audit(req: AuditRequest, request: Request):
    rate_limit(request, 6)
    try:
        url = clean_url(req.url)
        await check_public(url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if jobs.locked():
        raise HTTPException(503, "The engine is busy. Try again in a minute.")

    async def stream():
        async with jobs:
            try:
                async for event in crawl(url, req.max_pages):
                    yield json.dumps(event) + "\n"
            except Exception as e:
                yield json.dumps({"type": "error", "message": f"Audit failed: {type(e).__name__}"}) + "\n"

    return StreamingResponse(stream(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/compare")
async def compare(req: CompareRequest, request: Request):
    rate_limit(request, 10)
    kw = req.keyword.lower().strip()
    pattern = re.compile(r"(?<!\w)" + re.escape(kw) + r"(?!\w)", re.I)

    async def one(client, raw):
        try:
            url = clean_url(raw)
        except ValueError:
            return {"url": raw, "error": "Invalid address"}
        rp, _ = await load_robots(client, url)
        if not rp.can_fetch(BOT_NAME, url):
            return {"url": url, "error": "Disallowed by robots.txt"}
        res = await fetch(client, url)
        reason = block_reason(res)
        if res["status"] != 200 or reason:
            return {"url": url, "error": reason or res.get("error") or f"HTTP {res['status']}"}
        p = await asyncio.to_thread(analyse, res)
        uses = len(pattern.findall(p["_text"]))
        return {"url": res["final"], "ms": res["ms"], "uses": uses,
                "density": round(uses * len(kw.split()) * 100 / max(p["words"], 1), 2),
                "in_title": bool(pattern.search(p["title"])), "in_h1": bool(pattern.search(" ".join(p["h1"]))),
                "in_description": bool(pattern.search(p["description"])),
                **{k: v for k, v in p.items() if not k.startswith("_")}}

    async with new_client() as client:
        mine, *others = await asyncio.gather(*(one(client, u) for u in [req.url, *req.competitors]))

    tips, good = [], [o for o in others if "error" not in o]
    if "error" not in mine:
        if not mine["in_title"]: tips.append(f"Add “{req.keyword}” to your title tag.")
        if not mine["in_h1"]: tips.append(f"Use “{req.keyword}” in your main H1 heading.")
        if not mine["in_description"]: tips.append("Mention the keyword in your meta description.")
        if good:
            avg = sum(o["words"] for o in good) / len(good)
            if mine["words"] < avg * 0.8:
                tips.append(f"Competitors average {int(avg)} words; you have {mine['words']}. Cover the topic in more depth.")
            if mine["schema"] == 0 and any(o["schema"] for o in good):
                tips.append("Competitors use structured data. Add JSON-LD schema.")
        if mine["missing_alt"]: tips.append(f"Add alt text to {mine['missing_alt']} images.")
    return {"keyword": req.keyword, "you": mine, "competitors": others, "tips": tips}


@app.get("/api/speed")
async def speed(url: str, request: Request):
    rate_limit(request, 6)
    key = os.getenv("PAGESPEED_API_KEY", "").strip()
    if not key:
        raise HTTPException(503, "PageSpeed key is not set on the server")
    try:
        target = clean_url(url)
        await check_public(target)
    except ValueError as e:
        raise HTTPException(400, str(e))

    async def run(client, strategy):
        try:
            r = await client.get("https://www.googleapis.com/pagespeedonline/v5/runPagespeed",
                                 params={"url": target, "strategy": strategy, "category": "performance"},
                                 headers={"X-Goog-Api-Key": key})
            lh = r.json()["lighthouseResult"]
            a = lh["audits"]
            ids = {"LCP": "largest-contentful-paint", "FCP": "first-contentful-paint",
                   "CLS": "cumulative-layout-shift", "TBT": "total-blocking-time", "SI": "speed-index"}
            return {"score": round(lh["categories"]["performance"]["score"] * 100),
                    **{k: a[v]["displayValue"] for k, v in ids.items()}}
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            return None

    async with httpx.AsyncClient(timeout=60) as client:
        mobile, desktop = await asyncio.gather(run(client, "mobile"), run(client, "desktop"))
    return {"mobile": mobile, "desktop": desktop}
