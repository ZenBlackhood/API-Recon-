API Recon Tool 

Authorized Non-destructive API reconnaissance and IDOR scanner. 

API Recon maps an APIs real attack surface from its open API swagger spec, then confirms Broken Object level Authorization using two test accounts you control. 

> ** For Authorized use only ** User this only on targets you have permission to test for. and only with accounts you own. 

How it works 

1. Recons: parses the spec and lists every endpoint, flagging the ones that take an object ID (userID, orderID and uuID).
2. BOLA test: For each flagged endpoint, request an object owned by Account A in three ways:
- as account A ( main account ) 
- as account B ( the attacker ) 
- with no authentication
3. Verdict: Compares the responses:
| Verdict | Meaning |
|---|---|
| `VULNERABLE` | B got 2xx and the response matches A's (≥90% similar) or contains A's IDs |
| `VULNERABLE (unauth too)` | Same as above, and the request with no login also succeeded |
| `REVIEW` | B got 2xx but the response differs; verify manually |
| `OK (B denied)` | Authorization is enforced |
| `SKIP` | A can't read its own object, or an ID is missing from `ids.json` |

## Safety by design 
- Sends **GET/HEAD only** by default (no writes or deletes)
- --scope refuses to run against any other hosts
- --delay rate-limit request (default 0.5s)
- Docent follow redirects, so a redirect to a login page isn't counted as success. 

## Install 
```bash
git clone https://github.com/ZenBlackhood/API-Recon-.git
cd API-Recon-
pip install -r requirements.txt
```

## Usage 
**Recon only:**
```bash
python3 api_recon.py --spec https://target.com/openapi.json
```

**BOLA test:**
Create `ids.json` with object IDs that **Account A** owns:
```json
{ "userId": 4821, "orderId": "a9f3c2e1" }

Run:
```bash
python3 api_recon.py --spec openapi.json \
  --auth-a "Authorization: Bearer <ACCOUNT_A_TOKEN>" \
  --auth-b "Authorization: Bearer <ACCOUNT_B_TOKEN>" \
  --ids ids.json \
  --scope api.target.com \
  --delay 1
```

### Options

| Flag | Description |
|---|---|
| `--spec` | OpenAPI/Swagger file or URL (JSON or YAML) **(required)** |
| `--base-url` | Override the server URL in the spec |
| `--auth-a` | Header for Account A (object owner) |
| `--auth-b` | Header for Account B (attacker) |
| `--ids` | JSON file of IDs owned by Account A |
| `--scope` | Allowed host; the scan stops if the target doesn't match |
| `--delay` | Seconds between requests (default `0.5`) |
| `--all-methods` | Also test POST/PUT/PATCH/DELETE (**not recommended**) |
| `--out` | Report file (default `api_recon_report.json`) |


## Example output

```
[+] 4 endpoints at http://127.0.0.1:8765
    GET    /users/{userId} <- ID param
    GET    /orders/{orderId} <- ID param
    GET    /health

[+] Testing BOLA (delay 0.0s, methods: GET/HEAD)
    GET    /users/{userId}     A=200 B=200 anon=401  VULNERABLE sim=1.0 leaked=[1]
    GET    /orders/{orderId}   A=200 B=403 anon=403  OK (B denied)
```

## Limitations

- Short numeric IDs (like `1`) can cause false "leaked" matches. Always confirm findings manually in Burp Suite before reporting.
- Only path parameters are tested. Query and body parameters aren't tested yet.
- Never commit real tokens or `ids.json` from a live program.
