"""Measures the gate and the local model on this hardware. Standard library, psutil and aiohttp.

python bench.py quality <corpus> --gate <cordon-gate.exe> --out <file.json> [--model-url http://127.0.0.1:8090/v1 --model NAME] [--vision]
python bench.py load --model-url ... --model NAME --out <file.json> [--levels 1,8,32,64,300] [--seconds 40]
python bench.py office --model-url ...[,...] --model NAME --out <file.json> [--levels 300,1000,3000] [--per-hour 20] [--seconds 120] [--vision]
    people who each start --per-hour checks at random moments; several addresses share the work.
    With --gate everything goes through real gates, so second checks and retries count too (no scans)
python bench.py coding <folder with source code> --gate <cordon-gate.exe> --model-url ... --model NAME --out <file.json> [--levels 10,25,50] [--seconds 180]
    developers who each let a coding tool work: it reads code, waits for the check, thinks about 12 seconds, reads on
python bench.py rules --gate <cordon-gate.exe> --out <file.json>
python bench.py big --gate <cordon-gate.exe> --out <file.json> --model-url ... --model NAME [--vision]
"""
import argparse, asyncio, json, random, re, statistics, subprocess, tempfile, time, urllib.request
from pathlib import Path

HERE = Path(__file__).parent
args = argparse.ArgumentParser()
args.add_argument("what", choices=["quality", "load", "rules", "big", "office", "coding"])
args.add_argument("corpus", nargs="?")
for name in ("--gate", "--out", "--model-url", "--model", "--levels", "--seconds", "--key", "--kinds", "--per-hour"):
    args.add_argument(name)
args.add_argument("--vision", action="store_true")
args = args.parse_args()


def share(values, part):
    values = sorted(values)
    return round(values[min(len(values) - 1, int(len(values) * part))], 3) if values else None


class Gate:
    def __init__(self, policy):
        self.dir = tempfile.mkdtemp(prefix="cordon-bench-")
        (Path(self.dir) / "policy.json").write_text(json.dumps(policy))
        self.process = subprocess.Popen([args.gate, "--data-dir", self.dir], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf8")
        self.at = json.loads(self.process.stdout.readline())

    def scan(self, body, timeout=900):
        request = urllib.request.Request(f"http://127.0.0.1:{self.at['apiPort']}/scan", json.dumps(body).encode(), {"content-type": "application/json", "authorization": f"Bearer {self.at['token']}"})
        start = time.perf_counter()
        answer = json.load(urllib.request.urlopen(request, timeout=timeout))
        return answer, time.perf_counter() - start

    def memory(self):
        import psutil
        info = psutil.Process(self.process.pid).memory_info()
        return {"nowMB": round(info.rss / 1e6), "peakMB": round(getattr(info, "peak_wset", info.rss) / 1e6)}

    def close(self):
        self.process.stdin.close()
        self.process.wait(20)


def policy(model):
    ai = {"enabled": bool(model), "url": args.model_url or "http://127.0.0.1:8090/v1", "model": args.model or "none"}
    if args.vision:
        ai["vision"] = True
    if args.key:
        ai["key"] = args.key
    return {"organization": "BlueLotus Pharma", "ai": ai}


def quality():
    import sys
    sys.path.insert(0, str(HERE))
    from hard import CASES
    corpus = Path(args.corpus)
    labels = json.loads((corpus / "labels.json").read_text())
    labels += [{"case": text[:60], "kind": "hard prompt", "private": bool(private), "file": "", "text": text} for private, text in CASES]
    if args.kinds:
        labels = [row for row in labels if row["kind"] in args.kinds.split(",")]
    result = {}
    for model in ([False, True] if args.model else [False]):
        gate = Gate(policy(model))
        rows = []
        for row in labels:
            path, typed = corpus / row["file"], row["kind"].endswith("prompt")
            # A neutral name, so the check judges the content.
            body = {"text": row.get("text") or path.read_text()} if typed else {"files": [{"path": str(path), "name": f"file{path.suffix}"}]}
            answer, took = gate.scan(body)
            part = answer["message"] if typed else answer["files"][0]["result"]
            rows.append({**row, "stopped": not answer["allowed"], "error": part["error"], "found": [f"{f['source']}:{f['category']}:{f['label']}:{f['sample']}" for f in part["findings"]], "seconds": round(took, 3)})
        table = {}
        for kind in dict.fromkeys(row["kind"] for row in rows):
            own = [row for row in rows if row["kind"] == kind]
            secret, plain = [r for r in own if r["private"]], [r for r in own if not r["private"]]
            table[kind] = {"caught": f"{sum(r['stopped'] for r in secret)}/{len(secret)}", "wronglyStopped": f"{sum(r['stopped'] for r in plain)}/{len(plain)}", "errors": sum(bool(r["error"]) for r in own), "median": share([r["seconds"] for r in own], 0.5), "p95": share([r["seconds"] for r in own], 0.95)}
        result["rules and model" if model else "rules only"] = {"table": table, "memory": gate.memory(), "rows": rows}
        print("rules and model" if model else "rules only", json.dumps(table, indent=1))
        gate.close()
    return result


def workload(seed):
    """Seven in ten are typed prompts, two are short documents, one fills a whole 12 KB chunk."""
    import corpus
    pick = random.Random(seed)
    texts = ["\n".join(corpus.lines(*case[2:])) for case in corpus.CASES]
    kind = pick.random()
    size = 1 if kind < 0.7 else 8 if kind < 0.9 else 60
    text = f"Request {seed}.\n" + "\n\n".join(pick.choice(texts) for _ in range(size))
    return text[:12_000]


def body(text):
    source = (HERE.parent / "src" / "ai.rs").read_text(encoding="utf8")
    system = re.search(r'const INSTRUCTIONS: &str = "(.*?)(?<!\\)";', source, re.S)[1].replace('\\"', '"')
    return {"model": args.model, "temperature": 0, "max_tokens": 2048, "stream": False, "reasoning_effort": "none", "chat_template_kwargs": {"enable_thinking": False}, "messages": [{"role": "system", "content": system}, {"role": "user", "content": f"TEXT:\n<<<\n{text}\n>>>"}]}


async def load():
    import aiohttp
    headers = {"authorization": f"Bearer {args.key}"} if args.key else {}
    result, seed, retries = {}, 0, []
    servers = args.model_url.split(",")
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0), timeout=aiohttp.ClientTimeout(total=600), headers=headers) as http:
        async def one(rows, text=None):
            nonlocal seed
            seed += 1
            start = time.perf_counter()
            try:
                answer = await patient(http, f"{servers[seed % len(servers)]}/chat/completions", body(text or workload(seed)), retries)
                good = any(sign in answer["choices"][0]["message"]["content"] for sign in ("{", "[]"))
                rows.append((time.perf_counter() - start, good, answer.get("usage", {})))
            except Exception as error:
                rows.append((time.perf_counter() - start, False, {"error": repr(error)[:200]}))

        await one([])
        for level in map(int, (args.levels or "1,4,8,16,32,64,300").split(",")):
            rows, begin = [], time.perf_counter()
            retries.clear()
            if level >= 200:
                # Everybody sends an ordinary prompt at the same moment.
                await asyncio.gather(*(one(rows, f"Burst {level}-{n}. {workload_text(level + n, 600)}") for n in range(level)))
            else:
                until = begin + float(args.seconds or 40)

                async def person():
                    while time.perf_counter() < until:
                        await one(rows)

                await asyncio.gather(*(person() for _ in range(level)))
            took = time.perf_counter() - begin
            good = [row for row in rows if row[1]]
            tokens = lambda key: sum(row[2].get(key, 0) for row in good)
            line = {"requests": len(rows), "failed": len(rows) - len(good), "retries": len(retries), "perSecond": round(len(good) / took, 2), "median": share([r[0] for r in good], 0.5), "p95": share([r[0] for r in good], 0.95), "longest": share([r[0] for r in good], 1), "readTokensPerSecond": round(tokens("prompt_tokens") / took), "writtenTokensPerSecond": round(tokens("completion_tokens") / took), "readPerRequest": round(tokens("prompt_tokens") / max(1, len(good))), "writtenPerRequest": round(tokens("completion_tokens") / max(1, len(good)))}
            result[str(level)] = line
            print(level, json.dumps(line), [r[2] for r in rows if not r[1]][:1], flush=True)
    return result


MIX = {"prompt": 0.75, "document": 0.15, "file of 10 pieces": 0.07, "scan of 5 pages": 0.03}


async def patient(http, url, asked, retries):
    """Like the gate: comes back to a busy server up to six times."""
    import aiohttp
    for attempt in range(7):
        try:
            async with http.post(url, json=asked) as reply:
                if reply.status == 200:
                    return await reply.json(content_type=None)
                why = f"status {reply.status}: {(await reply.text())[:150]}"
                if reply.status < 500 and reply.status != 429 and "held prompt is gone" not in why:
                    raise ValueError(why)
        except aiohttp.ClientConnectionError as error:
            why = repr(error)[:150]
        if attempt < 6:
            retries.append(why)
            await asyncio.sleep(min(8, 2 ** attempt) * random.uniform(0.5, 1.5))
    raise ValueError(why)


async def office():
    import aiohttp, base64, corpus
    servers = [url.strip() for url in args.model_url.split(",")]
    headers = {"authorization": f"Bearer {args.key}"} if args.key else {}
    cases = {case[0]: case[2:] for case in corpus.CASES}
    scans = [base64.b64encode(corpus.picture(*cases[name], scan=True)).decode() for name in ("salaries", "recipe", "travel", "safety", "history")]
    cut = lambda seed, size: f"Request {seed}.\n" + (workload_text(seed, size))
    result, count, retries = {}, 0, []
    # shortcut: 40 gates stand for all laptops, raise it when more than 160 model calls run at once
    gates = [Gate(policy(True)) for _ in range(40)] if args.gate else []
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0), timeout=aiohttp.ClientTimeout(total=300 if gates else 90), headers=headers) as http:
        async def through_gate(seed, kind, rows):
            gate, start = gates[seed % len(gates)], time.perf_counter()
            size = {"prompt": 600, "document": 12_000}.get(kind, 120_000)
            try:
                async with http.post(f"http://127.0.0.1:{gate.at['apiPort']}/scan", json={"text": cut(seed, size)}, headers={"authorization": f"Bearer {gate.at['token']}"}) as answer:
                    error = (await answer.json())["message"]["error"]
            except Exception as problem:
                error = repr(problem)
            rows.append((kind, time.perf_counter() - start, error and error[:120], 0, 0))

        async def ask(question):
            nonlocal count
            count += 1
            asked = body("")
            asked["messages"][1]["content"] = question
            asked["max_tokens"] = 1024
            asked["response_format"] = {"type": "json_object"}
            answer = await patient(http, f"{servers[count % len(servers)]}/chat/completions", asked, retries)
            if not any(sign in answer["choices"][0]["message"]["content"] for sign in ("{", "[]")):
                raise ValueError("unreadable answer")
            return answer.get("usage", {})

        async def check(seed, kind, rows):
            if gates:
                return await through_gate(seed, kind, rows)
            text = lambda n, size: f"TEXT:\n<<<\n{cut(seed * 100 + n, size)}\n>>>"
            if kind == "prompt":
                questions = [text(0, 600)]
            elif kind == "document":
                questions = [text(0, 12_000)]
            elif kind.startswith("scan"):
                questions = [[{"type": "text", "text": f"Request {seed}. TEXT is in this picture. Quote the words that disclose something private."}, {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{scan}"}}] for scan in scans] + [text(0, 5_000)]
            else:
                questions = [text(n, 12_000) for n in range(10)]
            # The gate sends four pieces of one file at a time.
            four, start = asyncio.Semaphore(4), time.perf_counter()

            async def limited(question):
                async with four:
                    return await ask(question)

            try:
                used = await asyncio.gather(*map(limited, questions))
                rows.append((kind, time.perf_counter() - start, None, sum(u.get("prompt_tokens", 0) for u in used), sum(u.get("completion_tokens", 0) for u in used)))
            except Exception as error:
                rows.append((kind, time.perf_counter() - start, repr(error)[:120], 0, 0))

        warm = []
        await check(1, "prompt", warm)
        if warm[0][2]:
            raise SystemExit(f"the server does not answer: {warm[0][2]}")
        kinds = MIX if args.vision and not gates else {name: part for name, part in MIX.items() if "scan" not in name}
        for people in map(int, (args.levels or "300,1000,3000").split(",")):
            pick, rate, length = random.Random(people), people * float(args.per_hour or 20) / 3600, float(args.seconds or 120)
            rows, running, at, begin = [], [], 0.0, time.perf_counter()
            retries.clear()
            while (at := at + pick.expovariate(rate)) < length:
                await asyncio.sleep(max(0, begin + at - time.perf_counter()))
                running.append(asyncio.create_task(check(people * 1000 + len(running), pick.choices(list(kinds), kinds.values())[0], rows)))
            await asyncio.gather(*running)
            good = [row for row in rows if not row[2]]
            took = time.perf_counter() - begin
            line = {"checksPerSecondAsked": round(rate, 2), "checks": len(rows), "failed": len(rows) - len(good), "retries": len(retries), "readTokensPerSecond": round(sum(r[3] for r in good) / took), "writtenTokensPerSecond": round(sum(r[4] for r in good) / took), "secondsToClearAfterLast": round(took - length, 1)}
            for kind in kinds:
                times = [row[1] for row in good if row[0] == kind]
                line[kind] = {"checks": len(times), "median": share(times, 0.5), "p95": share(times, 0.95)}
            result[f"{people} people"] = line
            print(people, json.dumps(line), [row[2] for row in rows if row[2]][:2], flush=True)
            if len(good) < len(rows) * 0.9:
                print("stopped here: the servers cannot keep up")
                break
    for gate in gates:
        gate.close()
    return {"throughGates": bool(gates), "servers": len(servers), "perPersonPerHour": float(args.per_hour or 20), "mix": kinds, "levels": result}


async def coding():
    import aiohttp
    files = [path.read_text(encoding="utf8", errors="ignore").splitlines(True) for path in Path(args.corpus).glob("*.py")]
    files, result = [lines for lines in files if len(lines) > 60], {}
    # shortcut: 40 gates stand for all developers, raise it when more than 160 model calls run at once
    gates = [Gate(policy(True)) for _ in range(40)]
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0), timeout=aiohttp.ClientTimeout(total=600)) as http:
        for people in map(int, (args.levels or "10,25,50").split(",")):
            rows, stopped, end = [], [], time.perf_counter() + float(args.seconds or 180)

            async def developer(number):
                pick, gate, turn = random.Random(people * 1000 + number), gates[number % len(gates)], 0
                await asyncio.sleep(pick.uniform(0, 12))
                while time.perf_counter() < end:
                    turn += 1
                    lines = pick.choice(files)
                    at, count = pick.randrange(len(lines) - 50), int(min(800, pick.lognormvariate(4.4, 1)) + 5)
                    text = f"{people}/{number}/{turn}\n" + "".join(lines[at:at + count])
                    start = time.perf_counter()
                    try:
                        async with http.post(f"http://127.0.0.1:{gate.at['apiPort']}/scan", json={"text": text}, headers={"authorization": f"Bearer {gate.at['token']}"}) as reply:
                            answer = await reply.json()
                        error = answer["message"]["error"]
                        if not answer["allowed"] and not error:
                            stopped.append({"text": text[:3000], "found": answer["message"]["findings"]})
                    except Exception as problem:
                        error = repr(problem)
                    rows.append((time.perf_counter() - start, error, len(text)))
                    await asyncio.sleep(pick.expovariate(1 / 12))

            await asyncio.gather(*map(developer, range(people)))
            times = [row[0] for row in rows if not row[1]]
            result[str(people)] = {"checks": len(rows), "failed": len(rows) - len(times), "averageKB": round(sum(row[2] for row in rows) / len(rows) / 1000, 1), "median": share(times, 0.5), "p95": share(times, 0.95), "longest": share(times, 1), "stopped": len(stopped), "whatStopped": stopped[:40]}
            print(people, json.dumps({**result[str(people)], "whatStopped": [(f["source"], f["label"], f["sample"]) for one in stopped[:15] for f in one["found"][:2]]}), flush=True)
    for gate in gates:
        gate.close()
    return result


def workload_text(seed, size):
    import corpus
    pick = random.Random(seed)
    # One in ten holds something private; those take longer, because the model writes it out.
    texts = ["\n".join(corpus.lines(*case[2:])) for case in corpus.CASES if not case[1]]
    if pick.random() < 0.1:
        texts = ["\n".join(corpus.lines(*case[2:])) for case in corpus.CASES if case[1]][:3] + texts
    parts = []
    while sum(map(len, parts)) < size:
        parts.append(pick.choice(texts))
    return "\n\n".join(parts)[:size]


def rules():
    """The Rust part alone: how fast it reads, and what memory it takes."""
    import concurrent.futures, sys
    sys.path.insert(0, str(HERE))
    gate, result = Gate(policy(False)), {"start": None}
    result["start"] = gate.memory()
    row = "Order {i}, 14 cartons of saline for the Pune store, packed on Monday, checked by the night shift.\n"
    for size in (1_000, 100_000, 1_000_000, 10_000_000, 30_000_000):
        text = "".join(row.format(i=i) for i in range(size // 90 + 1))[:size]
        _, took = gate.scan({"text": text})
        result[f"text {size // 1000} KB"] = {"seconds": round(took, 3), "MBperSecond": round(size / 1e6 / took, 1), **gate.memory()}
        print(size, result[f"text {size // 1000} KB"], flush=True)
    texts = [workload(i) for i in range(3000)]
    for people in (1, 50, 300):
        with concurrent.futures.ThreadPoolExecutor(people) as pool:
            begin = time.perf_counter()
            times = list(pool.map(lambda text: gate.scan({"text": text})[1], texts))
        result[f"{people} at once"] = {"perSecond": round(len(texts) / (time.perf_counter() - begin)), "median": share(times, 0.5), "p95": share(times, 0.95), **gate.memory()}
        print(people, result[f"{people} at once"], flush=True)
    gate.close()
    return result


def big():
    """Large files that are harmless apart from one hidden place, and the same files without it."""
    import io, sys, zipfile
    sys.path.insert(0, str(HERE))
    import corpus, docx, openpyxl
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas

    cases = {case[0]: case[2:] for case in corpus.CASES}
    dull = ["\n".join(corpus.lines(*case[2:])) for case in corpus.CASES if not case[1] and case[0] != "publicfirm"]
    secret = "\n".join(corpus.lines(*cases["merger"]))

    def prose(size, hidden, seed=3):
        pick, parts, length = random.Random(seed), [], 0
        while length < size:
            parts.append(pick.choice(dull))
            length += len(parts[-1])
        if hidden:
            parts.insert(len(parts) * 7 // 10, secret)
        return "\n\n".join(parts)

    def pages(count, hidden, scan):
        out, pick = io.BytesIO(), random.Random(5)
        page = canvas.Canvas(out, pagesize=(595, 842))
        pictures = {}
        for number in range(count):
            name = "merger" if hidden and number == count * 7 // 10 else pick.choice(["recipe", "travel", "history", "safety", "jobad"])
            if scan:
                pictures.setdefault(name, ImageReader(io.BytesIO(corpus.picture(*cases[name], scan=True))))
                page.drawImage(pictures[name], 0, 0, 595, 842)
            else:
                y = 800
                for line in "\n".join([f"Page {number + 1}", *corpus.lines(*cases[name]), prose(1500, False, number)]).splitlines():
                    while line and y > 30:
                        page.drawString(40, y, line[:100])
                        line, y = line[100:], y - 14
            page.showPage()
        page.save()
        return out.getvalue()

    def sheet(rows, hidden):
        book = openpyxl.Workbook(write_only=True)
        first = book.create_sheet("Stock")
        first.append(["Item", "Colour", "Pieces on shelf", "Shelf"])
        for number in range(rows):
            first.append([f"Cardboard box size {number % 40}", ["brown", "white"][number % 2], number * 7 % 500, f"R{number % 90}"])
        if hidden:
            second = book.create_sheet("Sheet2")
            for row in corpus.lines(*cases["salaries"]):
                second.append(row.split(" | "))
        out = io.BytesIO()
        book.save(out)
        return out.getvalue()

    def table(rows, hidden):
        """Every row of the bad one is private, as in an export of the payroll system."""
        pick = random.Random(9)
        head = "Employee,Department,Yearly pay,Rating\n" if hidden else "Item,Colour,Pieces on shelf,Shelf\n"
        names = ["Ravi Menon", "Asha Pillai", "Imran Shaikh", "Meera Joshi", "Karan Shah", "Divya Rao"]
        return (head + "".join(f"{pick.choice(names)} {n},Plant {n % 7},{pick.randrange(4, 60)}00000,{pick.randrange(2, 5)}\n" if hidden else f"Box size {n % 40},brown,{n * 7 % 500},R{n % 90}\n" for n in range(rows))).encode()

    def archive(files, hidden):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as pack:
            for number in range(files):
                document = docx.Document()
                document.add_paragraph(secret if hidden and number == files * 7 // 10 else f"Note {number}\n" + dull[number % len(dull)])
                one = io.BytesIO()
                document.save(one)
                pack.writestr(f"notes/{number}.docx", one.getvalue())
        return out.getvalue()

    plan = [(f"typed text {size // 1000} KB", None, lambda hidden, size=size: prose(size, hidden).encode()) for size in (3_000, 30_000, 100_000, 300_000, 800_000)]
    plan += [(f"CSV with {rows:,} rows", "csv", lambda hidden, rows=rows: table(rows, hidden)) for rows in (1_000, 20_000, 200_000)]
    plan += [("Excel with 5,000 rows, secret on a second sheet", "xlsx", lambda hidden: sheet(5_000, hidden)), ("Excel with 100,000 rows, secret on a second sheet", "xlsx", lambda hidden: sheet(100_000, hidden))]
    plan += [("PDF with 30 pages", "pdf", lambda hidden: pages(30, hidden, False)), ("PDF with 200 pages", "pdf", lambda hidden: pages(200, hidden, False))]
    plan += [("scanned PDF with 10 pages", "pdf", lambda hidden: pages(10, hidden, True)), ("scanned PDF with 60 pages", "pdf", lambda hidden: pages(60, hidden, True)), ("zip with 100 Word files", "zip", lambda hidden: archive(100, hidden))]
    result, folder = {}, Path(tempfile.mkdtemp(prefix="cordon-big-"))
    for model in (False, True):
        gate = Gate(policy(model))
        for name, kind, make in plan:
            line = {}
            for hidden in (True, False):
                data = make(hidden)
                if kind:
                    path = folder / f"file.{kind}"
                    path.write_bytes(data)
                    body = {"files": [{"path": str(path), "name": path.name}]}
                else:
                    body = {"text": data.decode()}
                answer, took = gate.scan(body)
                part = answer["files"][0]["result"] if kind else answer["message"]
                line["with secret" if hidden else "harmless"] = {"KB": len(data) // 1000, "stopped": not answer["allowed"], "error": part["error"], "found": len(part["findings"]), "first": [f"{f['source']}:{f['label']}:{f['sample']}" for f in part["findings"][:4]], "seconds": round(took, 2)}
            line["memory"] = gate.memory()
            result.setdefault("rules and model" if model else "rules only", {})[name] = line
            print("model" if model else "rules", name, json.dumps(line, ensure_ascii=False), flush=True)
        gate.close()
    return result


answer = asyncio.run({"load": load, "office": office, "coding": coding}[args.what]()) if args.what in ("load", "office", "coding") else {"quality": quality, "rules": rules, "big": big}[args.what]()
if args.out:
    Path(args.out).write_text(json.dumps(answer, indent=1))
