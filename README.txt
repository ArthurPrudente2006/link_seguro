link-seguro-min — estrutura reduzida

FRONT
- index.html (intocado, do usuário)
- Demais assets (CSS/JS/PNG) copiados da sua pasta original ou gerados como stubs mínimos (mesmos nomes).

BACKEND
- api/main.py (FastAPI, seu app consolidado)
- requirements.txt, Dockerfile, run.sh/run.ps1

Como rodar (local):
  python -m pip install -r requirements.txt
  uvicorn api.main:app --host 0.0.0.0 --port 8000

Substituição:
- Use toda a pasta link-seguro-min/ como projeto reduzido.
- Se quiser manter seus PNGs reais de logo, substitua front/logo.png pelo seu.
