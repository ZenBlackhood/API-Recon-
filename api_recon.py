#!/usr/bin/env python3
"""
API-Recon: authorized, non-destructive API recon + IDOR/BOLA scanner.

1. Maps an API's attack surface from its OpenAPI/Swagger spec.
2. Confirms BOLA with two test accounts you own:
   Account A owns the objects. Account B requests the same objects.
   If B (or no auth at all) gets A's data back, that's a finding.

Safe by default: only GET/HEAD requests are sent. Use only on in-scope
targets where you're authorized (bug bounty scope, your own accounts).
"""
import argparse, json, re, sys, time
from difflib import SequenceMatcher
from urllib.parse import urlencode, urljoin, urlparse

import requests

SAFE_METHODS = {"get", "head"}
PATH_VAR = re.compile(r"{([^}]+)}")
ID_PARAM = re.compile(r"(^id$|[_-]id$|uuid|guid|account|user|order|invoice|doc|file|project|org)", re.I)
CAMEL_ID = re.compile(r"[a-z0-9]Id$")  # orderId, userId (case-sensitive so "paid" doesn't match)


def is_id_param(name):
    return bool(ID_PARAM.search(name) or CAMEL_ID.search(name))


# ---------- Recon ----------
def load_spec(src):
    if src.startswith(("http://", "https://")):
        text = requests.get(src, timeout=15).text
    else:
        with open(src, encoding="utf-8") as f:
            text = f.read()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        import yaml  # pip install pyyaml (only needed for YAML specs)
        return yaml.safe_load(text)


def base_url_from(spec, spec_src=""):
    if spec.get("servers"):                                   # OpenAPI 3
        server = spec["servers"][0]
        url = server["url"]
        for name, var in server.get("variables", {}).items():
            url = url.replace("{" + name + "}", str(var.get("default", "")))
        if not url.startswith(("http://", "https://")) and spec_src.startswith(("http://", "https://")):
            url = urljoin(spec_src, url)                      # relative server URL, e.g. "/v1"
        return url.rstrip("/")
    if spec.get("host"):                                      # Swagger 2
        scheme = (spec.get("schemes") or ["https"])[0]
        return f"{scheme}://{spec['host']}{spec.get('basePath', '')}".rstrip("/")
    return ""


def map_surface(spec):
    """Return every endpoint with its method, params, and whether it takes an object ID."""
    endpoints = []
    for path, item in spec.get("paths", {}).items():
        shared = item.get("parameters", [])
        for method, op in item.items():
            if method not in {"get", "post", "put", "patch", "delete", "head"}:
                continue
            params = shared + op.get("parameters", [])
            declared = [p["name"] for p in params if p.get("in") == "path"]
            path_params = list(dict.fromkeys(declared + PATH_VAR.findall(path)))
            query_params = [p["name"] for p in params if p.get("in") == "query"]
            id_params = [p for p in path_params if is_id_param(p)]
            id_query = [p for p in query_params if is_id_param(p)]
            endpoints.append({
                "method": method.upper(),
                "path": path,
                "path_params": path_params,
                "id_params": id_params,
                "id_query_params": id_query,
                "auth_required": bool(op.get("security", spec.get("security"))),
                "op_id": op.get("operationId", ""),
            })
    return endpoints


# ---------- BOLA test ----------
def fill_path(path, ids, query_params=()):
    missing = [p for p in PATH_VAR.findall(path) if p not in ids]
    if missing:
        return None, missing
    filled = PATH_VAR.sub(lambda m: str(ids[m.group(1)]), path)
    query = {p: ids[p] for p in query_params if p in ids}
    if query:
        filled += "?" + urlencode(query)
    return filled, []


def send(session, method, url, headers):
    # Clear cookies so a Set-Cookie from one identity never rides along on the next request.
    session.cookies.clear()
    try:
        r = session.request(method, url, headers=headers, timeout=15, allow_redirects=False)
        return r.status_code, r.text[:20000]
    except requests.RequestException as e:
        return None, str(e)


def similarity(a, b):
    return round(SequenceMatcher(None, a[:5000], b[:5000]).ratio(), 2)


def markers_from(body, exclude):
    """Distinctive values from A's JSON response (emails, names, amounts), minus the IDs in the URL."""
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return []
    out, stack = [], [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, bool) or node is None:
            continue
        else:
            s = str(node)
            if len(s) >= 4 and s not in exclude:
                out.append(s)
    return list(dict.fromkeys(out))


def is_2xx(code):
    return code is not None and 200 <= code < 300


def exposure(a_body, other, markers):
    """Does this response expose A's object? Returns (leaked_markers, similarity, exposed)."""
    code, body = other
    if not is_2xx(code):
        return [], 0.0, False
    leaked = [m for m in markers if m in body]
    sim = similarity(a_body, body)
    if markers:
        return leaked, sim, bool(leaked)
    # Non-JSON or no distinctive fields: fall back to similarity, ignoring empty bodies.
    return leaked, sim, bool(body.strip()) and sim >= 0.9


def verdict(method, a, b, anon, owned_values):
    if method.lower() not in SAFE_METHODS:
        # Writes: A is never sent (it would change A's object), so just flag accepted requests.
        if is_2xx(b[0]) or is_2xx(anon[0]):
            who = "B+anon" if is_2xx(b[0]) and is_2xx(anon[0]) else ("B" if is_2xx(b[0]) else "anon")
            return f"REVIEW (write accepted for {who}; verify manually)"
        return "OK (B denied)"

    a_code, a_body = a
    if not is_2xx(a_code):
        return "SKIP (A cannot read own object)"
    if not is_2xx(b[0]):
        return "OK (B denied)"
    if not a_body.strip():  # HEAD or empty response: no content to compare
        return "REVIEW (B got 2xx, no body to compare)"

    markers = markers_from(a_body, {str(v) for v in owned_values})
    leaked, sim, exposed = exposure(a_body, b, markers)
    if exposed:
        _, _, anon_exposed = exposure(a_body, anon, markers)
        tag = "VULNERABLE (unauth too)" if anon_exposed else "VULNERABLE"
        return f"{tag} sim={sim} leaked={leaked[:5]}"
    return f"REVIEW (B got 2xx, sim={sim})"


def scan(endpoints, base, hdr_a, hdr_b, ids, delay, all_methods):
    s = requests.Session()
    results = []
    no_response = (None, "")
    for ep in endpoints:
        if not (ep["id_params"] or ep["id_query_params"]):
            continue
        is_safe = ep["method"].lower() in SAFE_METHODS
        if not is_safe and not all_methods:
            continue
        path, missing = fill_path(ep["path"], ids, ep["id_query_params"])
        if not path:
            results.append({**ep, "verdict": f"SKIP (no ID for {missing})"})
            continue
        url = base + path
        a = no_response
        if is_safe:
            a = send(s, ep["method"], url, hdr_a); time.sleep(delay)
        b = send(s, ep["method"], url, hdr_b); time.sleep(delay)
        n = send(s, ep["method"], url, {});    time.sleep(delay)
        owned = [ids[p] for p in ep["id_params"] + ep["id_query_params"] if p in ids]
        results.append({**ep, "url": url, "status_a": a[0], "status_b": b[0],
                        "status_anon": n[0], "verdict": verdict(ep["method"], a, b, n, owned)})
    return results


def parse_header(h):
    k, sep, v = h.partition(":")
    if not sep or not k.strip():
        sys.exit(f'[!] Bad header "{h}". Use the form "Name: value".')
    return {k.strip(): v.strip()}


def main():
    ap = argparse.ArgumentParser(description="Authorized API recon + IDOR/BOLA scanner")
    ap.add_argument("--spec", required=True, help="OpenAPI/Swagger file or URL")
    ap.add_argument("--base-url", help="Override the server URL from the spec")
    ap.add_argument("--auth-a", help='Account A (object owner) header, e.g. "Authorization: Bearer xxx"')
    ap.add_argument("--auth-b", help="Account B (attacker) header")
    ap.add_argument("--ids", help='JSON file of IDs that A owns, e.g. {"userId": 123, "orderId": "abc"}')
    ap.add_argument("--scope", help="Only allow requests to this host (required for the BOLA test)")
    ap.add_argument("--delay", type=float, default=0.5, help="Seconds between requests (default 0.5)")
    ap.add_argument("--all-methods", action="store_true",
                    help="Also send POST/PUT/PATCH/DELETE as B and anon (NOT recommended; use throwaway IDs)")
    ap.add_argument("--out", default="api_recon_report.json")
    args = ap.parse_args()

    spec = load_spec(args.spec)
    base = (args.base_url or base_url_from(spec, args.spec)).rstrip("/")
    endpoints = map_surface(spec)

    print(f"\n[+] {len(endpoints)} endpoints at {base or '(no base URL)'}")
    for ep in endpoints:
        flag = " <- ID param" if ep["id_params"] or ep["id_query_params"] else ""
        print(f"    {ep['method']:6} {ep['path']}{flag}")

    report = {"base_url": base, "endpoints": endpoints, "bola": []}

    if args.auth_a and args.auth_b and args.ids:
        if not args.scope:
            sys.exit("[!] --scope <host> is required for the BOLA test. Stopping.")
        host = urlparse(base).hostname
        if host != args.scope:
            sys.exit(f"[!] {host} is not in scope ({args.scope}). Stopping.")
        with open(args.ids) as f:
            ids = json.load(f)
        print(f"\n[+] Testing BOLA (delay {args.delay}s, methods: {'ALL' if args.all_methods else 'GET/HEAD'})")
        report["bola"] = scan(endpoints, base, parse_header(args.auth_a),
                              parse_header(args.auth_b), ids, args.delay, args.all_methods)
        for r in report["bola"]:
            print(f"    {r['method']:6} {r['path']:40} A={r.get('status_a')} "
                  f"B={r.get('status_b')} anon={r.get('status_anon')}  {r['verdict']}")
    else:
        print("\n[i] Recon only. Add --auth-a, --auth-b, --ids and --scope to run the BOLA test.")

    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Report saved: {args.out}")


if __name__ == "__main__":
    main()
