"""Compare every generated report, excluding only documented volatile fields."""
import difflib
from hashlib import sha256
import json
from pathlib import Path
import sys


class Number(str):
    """Keep JSON numbers unquoted and preserve their exact spelling."""


def canonical(value, depth=0):
    if isinstance(value, dict):
        items = [f"{json.dumps(key)}: {canonical(val, depth + 1)}"
                 for key, val in sorted(value.items())]
        opening, closing = "{", "}"
    elif isinstance(value, list):
        items = [canonical(item, depth + 1) for item in value]
        opening, closing = "[", "]"
    elif isinstance(value, Number):
        return str(value)
    else:
        return json.dumps(value, allow_nan=False)
    if not items:
        return opening + closing
    indent = "  " * (depth + 1)
    return opening + "\n" + indent + (",\n" + indent).join(items) + "\n" + "  " * depth + closing


def normalized(path):
    doc = json.loads(path.read_text(), parse_int=Number, parse_float=Number)
    if path.name == "fleet.json":
        del doc["metadata"]["generatedAt"]
        for cluster in doc["clusters"]:
            del cluster["duration"]
            del cluster["report"]["generationTime"]
            del cluster["report"]["reportGUID"]
    else:
        del doc["generationTime"]
        del doc["reportGUID"]
    return canonical(doc) + "\n"


def main(root):
    result = 0
    for case, code in (("per-context", "0"), ("gate", "1"), ("fleet-report", "0")):
        before, after = (root / revision / case for revision in ("baseline", "head"))
        reports = {f"report.{ctx}.json" for ctx in ("alpha", "beta", "gamma", "delta")}
        if case == "fleet-report":
            reports.add("fleet.json")
        for directory in (before, after):
            if (directory / "exit.txt").read_text().strip() != code:
                raise ValueError(f"unexpected exit code in {directory}")
            if {path.name for path in directory.glob("*.json")} != reports:
                raise ValueError(f"missing or unexpected reports in {directory}")
        print(f"{case}: CLI exits {code}/{code}, {len(reports)} report pairs")
        for name in sorted(reports):
            a, b = normalized(before / name), normalized(after / name)
            print(f"normalized unified diff: baseline/{case}/{name} head/{case}/{name}")
            diff = list(difflib.unified_diff(a.splitlines(True), b.splitlines(True),
                                            f"baseline/{case}/{name}", f"head/{case}/{name}"))
            if diff:
                sys.stdout.writelines(diff)
                result = 1
            print(f"exit={bool(diff):d}; baseline sha256={sha256(a.encode()).hexdigest()}; "
                  f"head sha256={sha256(b.encode()).hexdigest()}")
    return result


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
