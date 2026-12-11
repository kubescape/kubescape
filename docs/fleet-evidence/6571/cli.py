"""Run the built Kubescape CLI against four local Kubernetes API doubles."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from hashlib import sha256
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

SIZES = {"alpha": 3, "beta": 11, "gamma": 7, "delta": 2}
KINDS = {"namespaces": ("Namespace", False), "pods": ("Pod", True),
         "nodes": ("Node", False), "serviceaccounts": ("ServiceAccount", True),
         "configmaps": ("ConfigMap", True)}


def serve(count):
    class API(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            path = urlsplit(self.path).path.rstrip("/")
            resource = path.rsplit("/", 1)[-1]
            code = 200
            if path == "/version":
                body = {"major": "1", "minor": "30", "gitVersion": "v1.30.0"}
            elif path == "/api":
                body = {"kind": "APIVersions", "versions": ["v1"]}
            elif path == "/apis":
                body = {"kind": "APIGroupList", "apiVersion": "v1", "groups": []}
            elif path == "/api/v1":
                body = {"kind": "APIResourceList", "groupVersion": "v1", "resources": [
                    {"name": name, "singularName": name.rstrip("s"), "kind": kind,
                     "namespaced": ns, "verbs": ["get", "list"]}
                    for name, (kind, ns) in KINDS.items()]}
            elif resource in KINDS:
                items = []
                if resource == "namespaces":
                    items = [{"apiVersion": "v1", "kind": "Namespace",
                              "metadata": {"name": "default", "uid": "ns-1"}}]
                elif resource == "pods":
                    items = [{"apiVersion": "v1", "kind": "Pod",
                              "metadata": {"name": "web" if i == 0 else f"web-{i}",
                                           "namespace": "default", "uid": f"pod-{i+1}"},
                              "spec": {"containers": [{"name": "web", "image": "nginx:1.27"}]}}
                             for i in range(count)]
                body = {"kind": KINDS[resource][0] + "List", "apiVersion": "v1",
                        "metadata": {}, "items": items}
            else:
                code = 404
                body = {"kind": "Status", "apiVersion": "v1", "status": "Failure",
                        "reason": "NotFound", "code": code}
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return ThreadingHTTPServer(("127.0.0.1", 0), API)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--compact", action="store_true")
    parser.add_argument("--compare", type=Path, help="head binary, using the same inputs and API servers")
    parser.add_argument("--capture", type=Path, help="fresh directory for baseline and head artifacts")
    opts = parser.parse_args()
    if opts.capture is not None and opts.compare is None:
        parser.error("--capture requires --compare")
    binary = opts.binary.resolve()
    policies = opts.checkout.resolve() / "core/cautils/getter/testdata"
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(TemporaryDirectory(prefix="kubescape-proof-")))
        config = {"apiVersion": "v1", "kind": "Config", "clusters": [], "contexts": [],
                  "users": [{"name": "user", "user": {"token": "e2e-token"}}]}
        for name, count in SIZES.items():
            server = cleanup.enter_context(serve(count))
            Thread(target=server.serve_forever, daemon=True).start()
            cleanup.callback(server.shutdown)
            config["clusters"].append({"name": name, "cluster": {
                "server": f"http://127.0.0.1:{server.server_port}"}})
            config["contexts"].append({"name": name, "context": {"cluster": name, "user": "user"}})
        (root / "kubeconfig.json").write_text(json.dumps(config))
        for filename in ("NSA.json", "exceptions.json", "controls-inputs.json"):
            shutil.copyfile(policies / filename, root / filename)
        if opts.compare:
            if opts.capture is None or opts.compact:
                parser.error("--compare requires --capture and cannot run the head-only wire check")
            opts.capture.mkdir(parents=True)
            inputs = opts.capture / "inputs"
            inputs.mkdir()
            shutil.copyfile(root / "kubeconfig.json", inputs / "kubeconfig.json")
            (inputs / "policies.sha256").write_text("\n".join(
                f"{sha256((root / name).read_bytes()).hexdigest()}  {name}"
                for name in ("NSA.json", "exceptions.json", "controls-inputs.json")) + "\n")
            for label, executable in (("baseline", binary), ("head", opts.compare.resolve())):
                print(f"=== {label} ===", flush=True)
                capture = opts.capture / label
                capture.mkdir()
                run_cases(root, executable, cleanup, capture=capture)
        else:
            run_cases(root, binary, cleanup, compact=opts.compact)


def run_cases(root, binary, cleanup, *, compact=False, capture=None):
    home = Path(cleanup.enter_context(TemporaryDirectory(dir=root, prefix="home-")))
    env = dict(os.environ, HOME=str(home), KUBECONFIG="kubeconfig.json", NO_PROXY="127.0.0.1,localhost")

    def scan(extra, expected, evidence=None):
        args = ["scan", "framework", "nsa", "--format=json", "--keep-local",
                "--use-from=NSA.json", "--controls-config=controls-inputs.json",
                "--exceptions=exceptions.json", "--retries=0", *extra]
        print("$", shlex.join(["kubescape", *args]), flush=True)
        result = subprocess.run([binary, *args], cwd=root, env=env,
                                capture_output=True, timeout=90, check=False)
        if evidence is not None:
            evidence.mkdir()
            (evidence / "stdout.txt").write_bytes(result.stdout)
            (evidence / "stderr.txt").write_bytes(result.stderr)
            (evidence / "exit.txt").write_text(f"{result.returncode}\n")
        if result.returncode != expected:
            raise RuntimeError(f"exit={result.returncode}, expected {expected}\n{result.stdout}\n{result.stderr}")
        return result.returncode

    def report(name):
        return json.loads((root / name).read_text())

    fleet = ["--kube-contexts=" + ",".join(SIZES), "--parallel=2", "--output=report.json"]
    for name, extra, expected in (("per-context", [], 0),
                                  ("gate", ["--compliance-threshold=100"], 1),
                                  ("fleet-report", ["--fleet-report=fleet.json"], 0)):
        for context in SIZES:
            (root / f"report.{context}.json").unlink(missing_ok=True)
        (root / "fleet.json").unlink(missing_ok=True)
        evidence = capture / name if capture is not None else None
        code = scan([*fleet, *extra], expected, evidence)
        if evidence is not None:
            for context in SIZES:
                filename = f"report.{context}.json"
                shutil.copyfile(root / filename, evidence / filename)
            if name == "fleet-report":
                shutil.copyfile(root / "fleet.json", evidence / "fleet.json")
        counts = {context: sum(r["object"]["kind"] == "Pod"
                               for r in report(f"report.{context}.json")["resources"])
                  for context in SIZES}
        result = {"case": name, "exit": code, "pods": counts}
        assert counts == SIZES, counts
        if name == "fleet-report":
            clusters = report("fleet.json")["clusters"]
            result["fleet"] = [[c["context"], c["status"], bool(c.get("report"))] for c in clusters]
            assert result["fleet"] == [[c, "scanned", True] for c in SIZES], result
        else:
            result["fleet"] = (root / "fleet.json").exists()
            assert result["fleet"] is False, result
        print(json.dumps(result))

    if compact:
        child = ["--kube-contexts=alpha", "--output=direct.json", "--fleet-child-result=child.json"]
        scan(child, 0)
        full = report("child.json")["clusters"][0]
        assert full["context"] == "alpha" and full["status"] == "scanned" and full["report"]
        print(json.dumps({"mode": "full", "context": full["context"], "status": full["status"],
                          "attempts": full["attempts"], "has_report": bool(full["report"])}))
        (root / "child.json").unlink()
        scan([*child, "--fleet-child-status-only"], 0)
        status = report("child.json")
        assert status == {"context": "alpha", "status": "scanned", "attempts": 1}, status
        print(json.dumps({"mode": "compact", "wire": status}))

if __name__ == "__main__":
    main()
