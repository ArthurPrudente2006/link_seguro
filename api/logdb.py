from pathlib import Path
import json

# Arquivo simples para registrar as consultas (JSONL)
LOG_FILE = Path(__file__).with_name("link_logs.jsonl")


def init_db():
    """
    Inicializa o "banco".
    Aqui é só um arquivo de log; se der erro, não levanta exceção.
    """
    try:
        LOG_FILE.touch(exist_ok=True)
    except Exception:
        # best-effort, não vamos travar a aplicação por causa disso
        pass


def log_request(url, verdict, notes, ts):
    """
    Registra uma linha de log com os dados da consulta.
    """
    try:
        entry = {
            "url": url,
            "verdict": verdict,
            "notes": notes,
            "ts": ts,
        }
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        # também é best-effort: se não conseguir logar, ignora
        pass
