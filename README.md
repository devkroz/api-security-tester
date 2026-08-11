# api-security-tester

Ferramenta de teste de segurança para APIs REST em Python puro.

## Testes
- JWT: alg=none, weak secret brute force, forgery
- IDOR (Insecure Direct Object Reference)
- Rate limiting
- CORS misconfiguration
- Missing authentication
- HTTP method tampering (PUT/DELETE/PATCH/TRACE)
- Information disclosure (headers, swagger)

## Uso
```bash
python3 apisec.py https://api.alvo.com -t "eyJ..."
```

Por Kroz — fullstack + cybersec.
