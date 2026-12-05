#!/usr/bin/env python3
"""warcextract.py - list / extract / verify records from da-archiver WARCs.

Record types written by da_crawl.py and the warrior pipeline, per archived page:

  `response`  the raw page HTML                    target = page url
  `response`  each crop window actually fetched    target = the exact
              `/v1/crop/w_W,h_H,x_X,y_Y/...` url
  `response`  the exact original when the
              `file.download` token route was used target = wixmp url + token
  `resource`  sidecars                             target = page url#comments.json etc.

No separate record for the assembled/stitched full-resolution image: every byte
of it is already in the WARC, either as the single whole-file/maximal-window
`response` (exact bytes) or as the N tile `response` records (re-derivable), so
writing it again would only duplicate or re-derive what is already archived.
Use `--rebuild` to produce it from the window records when you need the file.

`response` records are real HTTP captures: the block is
`HTTP/1.1 <status> ...\\r\\n<headers>\\r\\n\\r\\n<body>`, and per ISO 28500
`WARC-Payload-Digest` covers the BODY while `WARC-Block-Digest` covers
head+body. This tool strips the head before writing an extracted file, so what
comes out is the archived body alone -- that is what makes `--target` output
byte-comparable against a file on disk. The crop windows are what make the
stitch auditable: their w/h/x/y offsets must tile the native canvas exactly, and
re-pasting them reproduces the full-resolution image.

Reads `.warc.gz` and `.warc.zst` (the latter needs the project's shared zstd
dictionary; `--zstd-dict-project deviantart` fetches and caches it).

Examples:
  python3 warcextract.py crawl.warc.gz --list
  python3 warcextract.py crawl.warc.zst --list --zstd-dict-project deviantart
  python3 warcextract.py crawl.warc.gz --target images-wixmp --out-dir extracted
  python3 warcextract.py crawl.warc.gz --index 3 --out-dir extracted
  python3 warcextract.py crawl.warc.gz --rebuild assembled.png
  python3 warcextract.py crawl.warc.gz --audit archive/manifest.jsonl
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tempfile

DICTIONARY_API = "https://legacy-api.arpa.li/dictionary"


def sha1_digest(data):
    return "sha1:" + base64.b32encode(hashlib.sha1(data).digest()).decode("ascii")


def fetch_zstd_dict(project, cache_dir=None, log=print):
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    try:
        import urllib.request
        with urllib.request.urlopen(
                "%s?project=%s" % (DICTIONARY_API, project), timeout=60) as r:
            meta = json.loads(r.read().decode("utf-8"))
        dict_id = str(meta["id"])
        cached = os.path.join(cache_dir or "/tmp",
                              "zstdict-%s-%s.zst" % (project, dict_id))
        if not os.path.exists(cached):
            with urllib.request.urlopen(meta["url"], timeout=120) as r:
                raw = r.read()
            if hashlib.sha256(raw).hexdigest() != meta["sha256"]:
                raise ValueError("dictionary sha256 mismatch")
            import zstandard
            if raw[:4] == b"\x28\xb5\x2f\xfd":
                raw = zstandard.ZstdDecompressor().decompress(raw)
            with open(cached, "wb") as fh:
                fh.write(raw)
            log("cached zstd dictionary %s (%d bytes)" % (dict_id, len(raw)))
        with open(cached, "rb") as fh:
            return fh.read()
    except Exception as exc:
        log("zstd dictionary unavailable (%s); falling back to gzip" % exc)
        return None


def read_records(path, zstd_dict=None):
    data = open(path, "rb").read()
    if path.endswith(".zst") or data[:4] in (b"\x28\xb5\x2f\xfd",
                                             b"\x5d\x2a\x4d\x18"):
        import zstandard
        dctx = zstandard.ZstdDecompressor(
            dict_data=zstandard.ZstdCompressionDict(zstd_dict)
            if zstd_dict else None)
        with dctx.stream_reader(io.BytesIO(data)) as r:
            raw = r.read()
    else:
        raw = gzip.decompress(data)

    pos, n = 0, len(raw)
    while pos < n:
        sep = raw.find(b"\r\n\r\n", pos)
        if sep == -1:
            break
        header_text = raw[pos:sep].decode("utf-8", "replace")
        length = 0
        for line in header_text.split("\r\n")[1:]:
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
                break
        body_start = sep + 4
        payload = raw[body_start:body_start + length]
        yield header_text, payload
        pos = body_start + length + 4


CROP_RE = re.compile(r"/v1/crop/w_(\d+),h_(\d+),x_(\d+),y_(\d+)/")


def iter_records(path, zstd_dict=None):
    """Yield (idx, headers, payload, http_head).

    `payload` is the WARC block minus the HTTP head for `response` records, so
    sha1(payload) == WARC-Payload-Digest for every record type. `http_head` is
    the framing bytes (b"" for `resource`/`warcinfo`).
    """
    for idx, (head, block) in enumerate(read_records(path, zstd_dict=zstd_dict)):
        headers = {}
        for line in head.split("\r\n")[1:]:
            if ": " in line:
                k, v = line.split(": ", 1)
                headers[k] = v
        hhead = b""
        if headers.get("WARC-Type") == "response" and block.startswith(b"HTTP/"):
            i = block.find(b"\r\n\r\n")
            if i > 0:
                hhead = block[:i + 4]
                block = block[i + 4:]
        yield idx, headers, block, hhead


EXT = {"text/html": ".html", "application/json": ".json",
       "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif",
       "application/warc-fields": ".fields"}


def load_dict(project, cache_dir=None):
    if not project:
        return None
    d = fetch_zstd_dict(project, cache_dir=cache_dir, log=lambda *_: None)
    if not d:
        sys.exit("could not fetch the zstd dictionary for project %r" % project)
    return d


def rebuild(path, out, zstd_dict=None, target=None):
    """Re-paste one image's crop windows in the WARC onto its native canvas.

    Proves from the archive alone that the image is derivable: no sidecar, no
    manifest, just the window records and their URL parameters.

    A real warrior WARC holds up to MULTI_ITEM_SIZE (1000) deviations, so it
    ordinarily contains windows for MANY different images -- and (x, y) alone
    does not identify a window: (0, 0) is the single most common tile origin
    (every single-maximal-window image and the first tile of every multi-tile
    image uses it), so grouping windows by (x, y) across the whole WARC
    collides unrelated images at the very first mismatch. Group by
    (base_uri, x, y) instead, and require `target` to pick one image's base
    URI when the WARC holds more than one.
    """
    from PIL import Image
    by_base = {}   # base_uri -> {(x, y): [body, ...]}
    sizes = {}     # base_uri -> (canvas_w, canvas_h)
    for _, h, p, _ in iter_records(path, zstd_dict=zstd_dict):
        if h.get("WARC-Type") != "response":
            continue
        uri = h.get("WARC-Target-URI") or ""
        m = CROP_RE.search(uri)
        if not m:
            continue
        base = uri.split("/v1/crop/", 1)[0]
        if target and target not in base:
            continue
        w, ht, x, y = map(int, m.groups())
        by_base.setdefault(base, {}).setdefault((x, y), []).append(p)
        cw, chh = sizes.get(base, (0, 0))
        sizes[base] = (max(cw, x + w), max(chh, y + ht))
    if not by_base:
        sys.exit("no /v1/crop/ window records in %s%s" % (
            path, (" matching --target %r" % target) if target else ""))
    if len(by_base) > 1:
        sys.exit("WARC holds crop windows for %d different images; pick one "
                 "with --target (a substring of its base_uri):\n  %s"
                 % (len(by_base), "\n  ".join(sorted(by_base))))
    base, windows = next(iter(by_base.items()))
    canvas_size = sizes[base]
    # a window may repeat when one item holds several SUB-ITEMS of the SAME
    # image (e.g. deduped across a multi-item WARC); each repeat must be
    # byte-identical or the archive is inconsistent
    for off, bodies in windows.items():
        if len({hashlib.sha1(b).hexdigest() for b in bodies}) != 1:
            sys.exit("window at %s differs between records for %s" % (off, base))
    canvas = Image.new("RGB", canvas_size)
    for (x, y), bodies in sorted(windows.items()):
        canvas.paste(Image.open(io.BytesIO(bodies[0])).convert("RGB"), (x, y))
    canvas.save(out)
    print("rebuilt %dx%d from %d window offsets -> %s"
          % (canvas_size[0], canvas_size[1], len(windows), out))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("warc")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--target", help="substring match on WARC-Target-URI")
    ap.add_argument("--index", type=int)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out-dir", default="extracted")
    ap.add_argument("--rebuild", metavar="OUT.png",
                    help="re-paste the crop windows into an image")
    ap.add_argument("--zstd-dict-project", default=None,
                    help="project id to fetch the shared zstd dictionary for")
    ap.add_argument("--zstd-dict-cache", default=None)
    ap.add_argument("--audit", help="manifest.jsonl to cross-check digests against")
    args = ap.parse_args(argv)

    zstd_dict = load_dict(args.zstd_dict_project, args.zstd_dict_cache)
    records = list(iter_records(args.warc, zstd_dict=zstd_dict))

    if args.rebuild:
        return rebuild(args.warc, args.rebuild, zstd_dict, target=args.target)

    if args.audit:
        import json
        from PIL import Image
        import numpy as np
        ok = True
        by_target = {}
        for _, h, p, _ in records:
            if h.get("WARC-Type") == "request":
                continue
            by_target.setdefault(h.get("WARC-Target-URI"), []).append((h, p))
        all_recs = [(h.get("WARC-Target-URI"), h, p) for _, h, p, _ in records]

        def digest_ok(h, p):
            return h.get("WARC-Payload-Digest", "") == sha1_digest(p)

        def audit_image(img):
            """No single record holds the full-resolution file any more (see
            module docstring), so verify it can be re-derived from the
            response record(s) that do exist, and that re-deriving it matches
            the locally cached copy."""
            if img.get("route") == "revisit":
                # A repeat of a base_uri already archived earlier in this same
                # WARC: no local file of its own, no fresh response records --
                # just one `revisit` record per original window, referring
                # back to it. Nothing to re-derive or diff; confirm the
                # revisit record(s) are actually there.
                base = img["base_uri"]
                hits = [h for t, h, p in all_recs
                       if h.get("WARC-Type") == "revisit"
                       and (t or "").startswith(base)]
                if not hits:
                    return False, "no revisit record for a revisit-route image"
                return True, "revisit (%d record(s))" % len(hits)
            disk = (open(img["path"], "rb").read()
                    if os.path.exists(img["path"]) else b"")
            if not disk:
                return False, "no local copy at %s" % img["path"]
            base = img["base_uri"]
            if img.get("route") == "download":
                hits = [(h, p) for t, h, p in all_recs
                       if h.get("WARC-Type") == "response"
                       and (t or "").startswith(base + "?token=")]
                if not hits:
                    return False, "no file.download response record"
                h, p = hits[0]
                if not digest_ok(h, p):
                    return False, "response payload fails its own digest"
                return hashlib.sha1(p).digest() == hashlib.sha1(disk).digest(), \
                    "bytes vs disk"
            plan = img.get("crop_plan")
            if not plan:
                return False, "no crop_plan to verify a crop-route image against"
            need = {(x, y) for x in plan["xs"] for y in plan["ys"]}
            found = {}
            for t, h, p in all_recs:
                if h.get("WARC-Type") != "response":
                    continue
                m = CROP_RE.search(t or "")
                if not m or not (t or "").startswith(base + "/v1/crop/"):
                    continue
                w, ht, x, y = map(int, m.groups())
                if (w, ht) == (plan["w"], plan["h"]) and (x, y) in need:
                    if not digest_ok(h, p):
                        return False, "window %s,%s fails its own digest" % (x, y)
                    found[(x, y)] = p
            missing = need - set(found)
            if missing:
                return False, "missing window(s) %r" % sorted(missing)
            canvas = Image.new("RGB", (img["width"], img["height"]))
            try:
                for (x, y), p in found.items():
                    canvas.paste(Image.open(io.BytesIO(p)).convert("RGB"), (x, y))
                a = np.asarray(canvas, dtype=np.int16)
                b = np.asarray(Image.open(io.BytesIO(disk)).convert("RGB"),
                               dtype=np.int16)
            except Exception as exc:
                return False, "unreadable image data: %s" % exc
            if a.shape != b.shape:
                return False, "re-derived size != disk size"
            return int(np.abs(a - b).max()) == 0, "pixels vs disk"

        for line in open(args.audit, encoding="utf-8"):
            o = json.loads(line)
            rec = o.get("rec") or {}
            for img in rec.get("images", []):
                good, note = audit_image(img)
                ok &= bool(good)
                dims = ("%sx%s" % (img.get("width"), img.get("height"))
                       if img.get("width") else "-")
                print("%s  %s  %s tiles=%s  (%s)"
                      % ("OK      " if good else "MISMATCH",
                         img["base_uri"][-40:], dims,
                         img.get("tiles"), note))
            if rec.get("html_path") and os.path.exists(rec["html_path"]):
                hits = by_target.get(rec["url"], [])
                if hits:
                    h, p = hits[0]
                    good = hashlib.sha1(open(rec["html_path"], "rb").read()).hexdigest() \
                        == hashlib.sha1(p).hexdigest()
                    ok &= good
                    print("%s  html  %s" % ("OK      " if good else "MISMATCH",
                                            rec["url"][:60]))
        print("audit:", "all records match manifest + disk" if ok else "PROBLEMS FOUND")
        return 0 if ok else 1

    picked = []
    for idx, h, p, hhead in records:
        if args.index is not None:
            if idx == args.index:
                picked.append((idx, h, p, hhead))
        elif args.target:
            if args.target in (h.get("WARC-Target-URI") or ""):
                picked.append((idx, h, p, hhead))
        elif args.all:
            picked.append((idx, h, p, hhead))
        if args.list:
            target = h.get("WARC-Target-URI") or "-"
            m = CROP_RE.search(target)
            tag = " w%sx%s@%s,%s" % m.groups() if m else ""
            print("%3d  %-9s %-24s %8d  %s%s"
                  % (idx, h.get("WARC-Type"), h.get("Content-Type"),
                     len(p), target[:80], tag))
    if args.list and not (args.target or args.all or args.index is not None):
        return 0

    os.makedirs(args.out_dir, exist_ok=True)
    n = 0
    for idx, h, p, hhead in picked:
        # Content-Type may carry parameters ("text/html; charset=utf-8")
        ctype = (h.get("Content-Type") or "").split(";")[0].strip()
        ext = EXT.get(ctype, ".bin")
        target = h.get("WARC-Target-URI") or ("record-%d" % idx)
        # strip the query (crop urls carry a ~500-char JWT in ?token=) and pull
        # the fragment out separately, so #assembled becomes a suffix and never
        # lands inside the stem
        frag = target.split("#", 1)[1] if "#" in target else ""
        path = target.split("#")[0].split("?")[0]
        stem = "_".join([seg for seg in path.split("/") if seg][-2:]) or "record"
        name = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem)[-72:]
        m = CROP_RE.search(target)
        if m:      # crop-window records keep their w/h/x/y so tiles never collide
            name = "crop_%s_%s_%s_%s" % m.groups()
        if frag:
            name += "_" + re.sub(r"[^A-Za-z0-9_.-]+", "_", frag)
        if name.lower().endswith(ext):
            ext = ""            # avoid "#comments.json" -> comments.json.json
        out = os.path.join(args.out_dir, "%03d-%s%s" % (idx, name, ext))
        with open(out, "wb") as fh:
            fh.write(p)          # body only: the HTTP head is NOT written out
        digest = sha1_digest(p)
        rtype = h.get("WARC-Type")
        if rtype == "request":
            good = True
            status = "no digest to check (request record)"
        else:
            expected = (h.get("WARC-Block-Digest") if rtype == "warcinfo"
                       else h.get("WARC-Payload-Digest"))
            good = digest == expected
            status = "OK" if good else "MISMATCH!"
        ok = good
        if hhead:
            # block digest must cover head+body
            bd = sha1_digest(hhead + p)
            ok = ok and bd == h.get("WARC-Block-Digest")
        print("extracted %s  (%d bytes, payload-digest %s%s)"
              % (out, len(p), status,
                 "" if not hhead else ", framing verified"))
        n += ok
    if picked and n != len(picked):
        print("WARNING: %d/%d records failed digest verification"
              % (len(picked) - n, len(picked)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
