"""Build the reader index from pinned BRCs. No network, compiler or Beads access."""
import argparse
import hashlib
import html
import json
import posixpath
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "planning"
REVIEWS = PLAN / "brc-reviews"
QUEUE = REVIEWS / "QUEUE.md"
PIN = json.loads((PLAN / "backlog.json").read_text(encoding="utf-8"))["references"]["brcs_commit"]
URL = f"https://github.com/bsv-blockchain/BRCs/blob/{PIN}/"
# Review order, distinct from the order in which repair issues were filed.
GROUPS = [
    ("P0", 1, [100]), ("P0", 2, [42]), ("P0", 3, [43]),
    ("P0", 10, [44, 12, 14, 16, 36]), ("P0", 11, [9, 67, 74]),
    ("P0", 12, [62, 95, 96]), ("P0", 13, [29, 155]),
    ("P0", 14, [73, 116, 98, 99]), ("P0", 15, [32, 75, 38, 39, 140, 157]),
    ("P1", 17, [2, 3, 77, 78]), ("P1", 18, [10, 11, 58, 71, 119]),
    ("P1", 19, [46, 65, 111, 112, 114, 153, 164]), ("P1", 20, [52, 53, 69, 72, 103, 104]),
    ("P2", 21, [162, 207, 209, 159, 160, 161, 176]),
]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def read_specs(rows):
    documents = {}
    for number, row in rows.items():
        path = ROOT / row["path"]
        require(path.is_file(), f"Missing {path}. Check out ReferenceRepos/BRCs at {PIN}.")
        raw = path.read_bytes()
        # The pinned files may have been checked out on Windows.
        lf = raw.replace(b"\r\n", b"\n")
        require(row["sha256"] in {hashlib.sha256(b).hexdigest() for b in (raw, lf, lf.replace(b"\n", b"\r\n"))},
                f"BRC-{number} differs from the pinned file")
        documents[number] = lf.decode("utf-8")
    return documents


def incoming_links(rows, documents, active):
    lookup = {row["path"]: n for n, row in rows.items()}
    counts = Counter()
    for n in active:
        folder = posixpath.dirname(rows[n]["path"])
        body = re.sub(r"^~~~.*?^~~~|^\x60{3}.*?^\x60{3}", "", documents[n], flags=re.M | re.S)
        paths = re.findall(r"(?<!!)\]\(([^#()\s]+\.md)(?:#[^()\s]*)?\)", body)
        refs = {lookup.get(posixpath.normpath(posixpath.join(folder, p))) for p in paths}
        counts.update(refs - {None, n})
    return counts


@lru_cache(maxsize=32)
def lines(path):
    # Unicode NEL occurs inside a JSON string in interface100. Only physical
    # line endings advance a source link, unlike str.splitlines().
    with path.open(encoding="utf-8") as stream:
        return [line.rstrip("\n") for line in stream]


def check_page(page, documents, row=None):
    body = page.read_text(encoding="utf-8")
    if row:
        require(row["sha256"] in body, f"{page.name} needs its current pin")
        require(URL + row["path"].split("BRCs/")[1] in body, f"{page.name} needs its pinned source")
    for i, line in enumerate(body.splitlines(), 1):
        where = f"{page.name} line {i}"
        laws, proofs = [], []
        for label, link in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", line):
            file, _, anchor = link.partition("#")
            if file.startswith(URL):
                doc = "ReferenceRepos/BRCs/" + file[len(URL):]
                require(doc in documents, f"{where} unknown spec {file}")
                content = documents[doc].rstrip("\n").split("\n")
            elif "://" in file:
                require("/BRCs/blob/" not in file, f"{where} stale BRC revision")
                continue
            else:
                path = (REVIEWS / file).resolve()
                require(path.is_relative_to(ROOT) and path.is_file(), f"{where} broken link {file}")
                if anchor.startswith("brc-"):
                    require(f"## {anchor.upper()}" in lines(path), f"{where} missing heading {link}")
                    continue
                if not anchor:
                    continue
                content = lines(path)
            if anchor.startswith("L"):
                idx = int(anchor[1:])
                require(1 <= idx <= len(content), f"{where} bad line {link}")
                source = content[idx - 1].strip()
                if file.endswith(("LAWS.bend", "PROOF.bend")):
                    is_law = file.endswith("LAWS.bend")
                    pattern = r"law (\w+):" if is_law else r"def Laws\.(\w+)\("
                    match = re.match(pattern, source)
                    require(match, f"{where} stale theorem link {link}")
                    (laws if is_law else proofs).append(match[1])
                if file.endswith(".jsonl"):
                    require(json.loads(source)["id"] == label, f"{where} stale fixture {label}")
        require(laws == proofs, f"{where} unmatched law and proof {laws} / {proofs}")


def trace_file(n):
    first = 1 + (n - 1) // 50 * 50
    return f"evidence-{first:04}-{first+49:04}.md"


@lru_cache(maxsize=None)
def fixture_index(file):
    with (ROOT / file).open(encoding="utf-8") as stream:
        return {json.loads(line)["id"]: i for i, line in enumerate(stream, 1) if line.strip()}


def trace_pages(rows):
    """Locate existing evidence without assigning it a semantic verdict."""
    inventory = PLAN / "capability-evidence.json"
    capabilities = json.loads(inventory.read_text(encoding="utf-8"))["capabilities"]
    offsets = {int(m[1]): i for i, line in enumerate(lines(inventory), 1)
               if (m := re.match(r'^    "(\d+)": \{', line))}
    laws = {m[1]: i for i, line in enumerate(lines(ROOT / "LAWS.bend"), 1)
            if (m := re.match(r"^law\s+(\w+)\s*:", line))}
    proofs = {m[1]: i for i, line in enumerate(lines(ROOT / "PROOF.bend"), 1)
              if (m := re.match(r"^def\s+Laws\.(\w+)", line))}
    pages = {}
    for key in sorted(capabilities, key=int):
        n = int(key)
        row = rows[n]
        url = URL + row["path"].split("BRCs/")[1]
        page = pages.setdefault(trace_file(n), [
            "# Evidence by BRC", "",
            "[Queue](QUEUE.md) · [How to read the evidence](README.md)", "",
            "Generated from the current capability inventory. These are reported bindings. "
            "A citation alone establishes neither execution nor coverage of the full requirement. "
            "Check the law's actual premises, its proof and the fixture oracle against the pinned text.", "",
        ])
        review = f"[Independent review]({n:04}.md)" if (REVIEWS / f"{n:04}.md").exists() else "Unreviewed"
        page.extend([f"## BRC-{n}", "", f"[{row['title']}]({url}) · "
                     f"[Inventory](../capability-evidence.json#L{offsets[n]}) · {review}", ""])
        for item in capabilities[key]["clauses"]:
            page.extend([f"### {item['id']}", "", html.escape(item["clause"], quote=False), ""])
            for assumption in item["assumptions"]:
                page.append("- " + html.escape(assumption, quote=False))
            page.extend(["", "| Evidence | Recorded scope | Source |", "|---|---|---|"])
            for ref in item["evidence"]:
                name = ref["id"]
                if ref["type"] == "law":
                    source = (f"[{name}](../../LAWS.bend#L{laws[name]}) · "
                              f"[Proof](../../PROOF.bend#L{proofs[name]})")
                else:
                    require(ref["type"] == "fixture", f"Unknown evidence kind for {name}")
                    file = ref["file"]
                    source = f"[{name}](../../{file}#L{fixture_index(file)[name]})"
                page.append(f"| {ref['type']} | {ref['scope']} | {source} |")
            page.append("")
    return {file: "\n".join(content) for file, content in pages.items()}, set(map(int, capabilities))


def render(rows, documents, evidence):
    active = {n for n, row in rows.items() if row["disposition"] == "planned"}
    deferred = {n for n, row in rows.items() if row["disposition"] == "deferred"}
    require(active | deferred == rows.keys(), "Unrecognized BRC disposition")
    counts = incoming_links(rows, documents, active)
    assigned = [n for _, _, numbers in GROUPS for n in numbers]
    require(len(set(assigned)) == len(assigned) and set(assigned) <= active, "Review groups overlap or contain inactive BRCs")
    rest = sorted(active - set(assigned), key=lambda n: (-counts[n], n))
    result = [
        "# BRC review queue", "",
        "[How to read the judgments](README.md) · [Pin manifest](../brc-coverage.json) · [Evidence index](../capability-evidence.json)", "",
        f"Search for **BRC-100** or any other number. {len(active)} active standards and {len(deferred)} deferred. "
        "Each title opens the pinned document. Evidence links lead to the recorded laws, proofs and fixtures. "
        "Only the review pages assess whether those slices satisfy the text.", "",
        "Order follows the wallet review programme. The Links column counts distinct active documents with a relative inline Markdown link to the target, excluding self references. "
        "This approximate measure of reuse orders the remaining standards, with ties by BRC number. "
        "The cross-wallet test is tracked separately under bsv-av1e.16.", "",
        "<!-- Generated by scripts/brc_review_queue.py --write -->", "",
        "| Priority | BRC | Pinned document | Links | Evidence | Review | Bead |",
        "|---|---|---|---:|---|---|---|",
    ]
    for priority, issue, numbers in [*GROUPS, ("P2", 22, rest), ("Deferred", None, sorted(deferred))]:
        for n in numbers:
            item = rows[n]
            title = item["title"].replace("|", "\\|").replace("[", "\\[")
            url = URL + item["path"].split("BRCs/")[1]
            page = REVIEWS / f"{n:04}.md"
            note = f"[Read assessment]({page.name})" if page.exists() else ("Unreviewed" if issue else "Deferred")
            binding = f"[Trace]({trace_file(n)}#brc-{n})" if n in evidence else "—"
            bead = f"bsv-av1e.{issue}" if issue else "—"
            result.append(f"| {priority} | BRC-{n} | [{title}]({url}) | {counts[n]} | {binding} | {note} | {bead} |")
    return "\n".join(result) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update QUEUE.md")
    args = parser.parse_args()
    catalog = json.loads((PLAN / "brc-coverage.json").read_text(encoding="utf-8"))["standards"]
    rows = {r["number"]: r for r in catalog}
    require(len(rows) == len(catalog), "Duplicate BRC in catalogue")
    documents = read_specs(rows)
    pages, evidence = trace_pages(rows)
    pages[QUEUE.name] = render(rows, documents, evidence)
    for file, expected in pages.items():
        path = REVIEWS / file
        if args.write:
            path.write_bytes(expected.encode("utf-8"))
        require(path.is_file() and path.read_text(encoding="utf-8") == expected,
                f"Missing or stale {file}. Run with --write.")
    by_path = {rows[n]["path"]: text for n, text in documents.items()}
    check_page(REVIEWS / "README.md", by_path)
    for file in pages:
        check_page(REVIEWS / file, by_path)
    for page in REVIEWS.glob("[0-9][0-9][0-9][0-9].md"):
        check_page(page, by_path, rows[int(page.stem)])
    print(f"Checked {len(rows)} pinned documents, queue assignments, review links and law/proof pairs.")


if __name__ == "__main__":
    main()
