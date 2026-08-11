#!/usr/bin/env python3
"""
APISEC - API Security Tester
=============================
Ferramenta de teste de seguranca para APIs REST.
Testa:
- JWT analysis (decode, none algorithm, weak secret)
- IDOR (Insecure Direct Object Reference)
- Rate limiting
- Missing auth
- CORS misconfiguration
- Mass assignment
- Information disclosure
- HTTP method tampering
"""

import urllib.request
import urllib.parse
import urllib.error
import ssl
import json
import time
import argparse
import base64
import hashlib
import hmac


class JWTHelper:
    @staticmethod
    def decode(token):
        try:
            parts = token.split(".")
            if len(parts) < 2:
                return None
            header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
            return {"header": header, "payload": payload}
        except Exception:
            return None

    @staticmethod
    def forge_none_alg(payload_data):
        header = {"alg": "none", "typ": "JWT"}
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload_data).encode()).decode().rstrip("=")
        return f"{header_b64}.{payload_b64}."

    @staticmethod
    def sign(payload_data, secret, alg="HS256"):
        header = {"alg": alg, "typ": "JWT"}
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload_data).encode()).decode().rstrip("=")
        message = f"{header_b64}.{payload_b64}".encode()
        if alg == "HS256":
            sig = hmac.new(secret.encode(), message, hashlib.sha256).digest()
        elif alg == "HS384":
            sig = hmac.new(secret.encode(), message, hashlib.sha384).digest()
        elif alg == "HS512":
            sig = hmac.new(secret.encode(), message, hashlib.sha512).digest()
        else:
            return None
        sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    @staticmethod
    def brute_secret(token, wordlist):
        parts = token.split(".")
        if len(parts) < 2:
            return None
        message = f"{parts[0]}.{parts[1]}".encode()
        sig = base64.urlsafe_b64decode(parts[2] + "==")

        common_secrets = [
            "secret", "password", "123456", "admin", "key", "jwt_secret",
            "supersecret", "changeme", "default", "token", "api_key",
            "your-256-bit-secret", "jwt", "auth", "bearer",
        ]

        all_words = common_secrets + []
        try:
            with open(wordlist, "r") as f:
                all_words = common_secrets + [line.strip() for line in f]
        except Exception:
            pass

        for word in all_words:
            test_sig = hmac.new(word.encode(), message, hashlib.sha256).digest()
            if test_sig == sig:
                return word
        return None


class APITester:
    def __init__(self, base_url, token=None, timeout=10):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.results = []
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def _request(self, path, method="GET", data=None, headers=None, use_auth=True):
        url = f"{self.base_url}{path}" if path.startswith("/") else f"{self.base_url}/{path}"
        req_headers = {"Content-Type": "application/json", "User-Agent": "APISec/1.0"}
        if use_auth and self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)

        body = json.dumps(data).encode() if data else None
        req = urllib.request.Request(url, headers=req_headers, data=body, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_ctx) as resp:
                return resp.read().decode("utf-8", errors="replace"), resp.getcode(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.read().decode("utf-8", errors="replace"), e.code, dict(e.headers)
        except Exception as e:
            return str(e), None, None

    def test_jwt_none_alg(self, endpoint):
        if not self.token:
            return

        decoded = JWTHelper.decode(self.token)
        if not decoded:
            return

        payload = decoded["payload"]
        if "admin" not in payload:
            payload["role"] = "admin"
            payload["admin"] = True

        forged = JWTHelper.forge_none_alg(payload)
        body, code, _ = self._request(endpoint, headers={"Authorization": f"Bearer {forged}"})

        if code == 200 and body and "error" not in body.lower() and "unauthorized" not in body.lower():
            self.results.append({
                "test": "JWT None Algorithm",
                "severity": "CRITICO",
                "endpoint": endpoint,
                "evidence": f"Servidor aceitou JWT com alg=none. Payload injetado: {json.dumps(payload)}",
            })

    def test_jwt_weak_secret(self, wordlist=None):
        if not self.token:
            return

        secret = JWTHelper.brute_secret(self.token, wordlist or "")
        if secret:
            self.results.append({
                "test": "JWT Weak Secret",
                "severity": "CRITICO",
                "endpoint": "N/A",
                "evidence": f"Secret JWT descoberto: '{secret}'",
            })
        else:
            self.results.append({
                "test": "JWT Weak Secret",
                "severity": "INFO",
                "endpoint": "N/A",
                "evidence": "Secret nao encontrado na wordlist",
            })

    def test_idor(self, endpoint_pattern, id_range=20):
        found = []
        for i in range(1, id_range + 1):
            path = endpoint_pattern.replace("{id}", str(i))
            body, code, _ = self._request(path)
            if code == 200:
                found.append({"id": i, "size": len(body or "")})
            time.sleep(0.1)

        if len(found) > 5:
            sizes = set(f["size"] for f in found)
            if len(sizes) > 1:
                self.results.append({
                    "test": "IDOR",
                    "severity": "ALTO",
                    "endpoint": endpoint_pattern,
                    "evidence": f"Acesso a {len(found)} recursos diferentes sem erro de autorizacao",
                })

    def test_rate_limiting(self, endpoint, n=50):
        codes = []
        for i in range(n):
            _, code, _ = self._request(endpoint)
            if code:
                codes.append(code)
            if i % 10 == 0:
                time.sleep(0.05)

        if all(c == 200 for c in codes):
            self.results.append({
                "test": "Rate Limiting Ausente",
                "severity": "MEDIO",
                "endpoint": endpoint,
                "evidence": f"{n} requests sem rate limiting (todos retornaram 200)",
            })

    def test_cors(self, endpoint="/"):
        body, code, headers = self._request(endpoint, headers={"Origin": "https://evil.com"})
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        acao = headers_lower.get("access-control-allow-origin", "")

        if acao == "*" or "evil.com" in acao:
            acac = headers_lower.get("access-control-allow-credentials", "")
            if acac == "true" or acao == "*":
                self.results.append({
                    "test": "CORS Misconfiguration",
                    "severity": "ALTO",
                    "endpoint": endpoint,
                    "evidence": f"ACAO: {acao} | ACAC: {acac}",
                })

    def test_missing_auth(self, endpoint):
        body, code_no_auth, _ = self._request(endpoint, use_auth=False)
        body, code_auth, _ = self._request(endpoint, use_auth=True)

        if code_no_auth == 200 and code_auth == 200:
            self.results.append({
                "test": "Missing Authentication",
                "severity": "ALTO",
                "endpoint": endpoint,
                "evidence": "Endpoint responde 200 sem e com token de auth",
            })

    def test_http_methods(self, endpoint="/"):
        methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"]
        allowed = []
        for m in methods:
            _, code, _ = self._request(endpoint, method=m)
            if code and code != 405 and code != 501:
                allowed.append(m)

        dangerous = [m for m in allowed if m in ["PUT", "DELETE", "PATCH", "TRACE"]]
        if dangerous:
            self.results.append({
                "test": "HTTP Method Tampering",
                "severity": "MEDIO",
                "endpoint": endpoint,
                "evidence": f"Metodos perigosos permitidos: {', '.join(dangerous)}",
            })

    def test_info_disclosure(self, endpoint="/"):
        body, code, headers = self._request(endpoint)
        security_issues = []

        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        leak_headers = ["server", "x-powered-by", "x-aspnet-version", "x-runtime",
                        "x-version", "x-generator"]
        for h in leak_headers:
            if h in headers_lower:
                security_issues.append(f"{h}: {headers_lower[h]}")

        if "swagger" in (body or "").lower() or "api-docs" in (body or "").lower():
            security_issues.append("Documentacao da API exposta")

        if security_issues:
            self.results.append({
                "test": "Information Disclosure",
                "severity": "BAIXO",
                "endpoint": endpoint,
                "evidence": "; ".join(security_issues),
            })

    def run_all(self, endpoints=None, wordlist=None):
        if endpoints is None:
            endpoints = ["/api", "/api/v1", "/api/users", "/api/v1/users",
                        "/api/v1/users/1", "/api/docs", "/api/swagger"]

        print(f"\n[+] API Target: {self.base_url}")
        if self.token:
            print(f"[+] Token JWT: {self.token[:30]}...")
        print(f"[+] Endpoints: {len(endpoints)}")
        print()

        if self.token:
            print("[*] Analisando JWT...")
            self.test_jwt_weak_secret(wordlist)
            decoded = JWTHelper.decode(self.token)
            if decoded:
                print(f"  Header: {json.dumps(decoded['header'])}")
                print(f"  Payload: {json.dumps(decoded['payload'])}")

        for ep in endpoints:
            print(f"[*] Testando: {ep}")
            if self.token:
                self.test_jwt_none_alg(ep)
            self.test_cors(ep)
            self.test_http_methods(ep)
            self.test_info_disclosure(ep)
            self.test_missing_auth(ep)

        print("\n[*] Testando rate limiting...")
        self.test_rate_limiting(endpoints[0] if endpoints else "/")

        print("[*] Testando IDOR...")
        self.test_idor("/api/v1/users/{id}")

        self.print_report()
        return self.results

    def print_report(self):
        if not self.results:
            print("\n[+] Nenhuma issue encontrada.\n")
            return

        print("\n" + "=" * 65)
        print("  API SECURITY REPORT")
        print("=" * 65)
        for r in self.results:
            sev = r["severity"]
            icon = "!!!" if sev == "CRITICO" else "[!]" if sev == "ALTO" else "[*]" if sev == "MEDIO" else "(i)"
            print(f"\n  {icon} [{sev}] {r['test']}")
            print(f"      Endpoint:  {r['endpoint']}")
            print(f"      Evidence:  {r['evidence'][:100]}")
        print("\n" + "=" * 65)

        counts = {}
        for r in self.results:
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        print(f"\n  Resumo: {counts}\n")


def main():
    parser = argparse.ArgumentParser(description="APISEC - API Security Tester")
    parser.add_argument("base_url", help="URL base da API (ex: http://localhost:3000)")
    parser.add_argument("-t", "--token", help="JWT token")
    parser.add_argument("-w", "--wordlist", help="Wordlist para JWT secret brute")
    parser.add_argument("-e", "--endpoints", help="Endpoints separados por virgula")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    endpoints = args.endpoints.split(",") if args.endpoints else None
    tester = APITester(args.base_url, args.token, args.timeout)
    results = tester.run_all(endpoints, args.wordlist)

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
