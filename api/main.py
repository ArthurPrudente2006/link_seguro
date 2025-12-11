# main.py
# FastAPI backend para validação de links - VERSÃO CORRIGIDA

from __future__ import annotations
from dotenv import load_dotenv
import os
import logging

# Configuração de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Carrega variáveis de ambiente
load_dotenv()

import ipaddress
import socket
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitedExceeded
from fastapi import Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
try:
    from . import logdb
    from . import api_integrations
except Exception:
    import logdb
    import api_integrations

import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import certifi
import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl


# =========================
# Configuração FastAPI
# =========================

# Redes bloqueadas para proteção SSRF
BLOCKED_NETWORKS = [
    ipaddress.ip_network('127.0.0.0/8'),      # localhost
    ipaddress.ip_network('10.0.0.0/8'),       # private
    ipaddress.ip_network('172.16.0.0/12'),    # private
    ipaddress.ip_network('192.168.0.0/16'),   # private
    ipaddress.ip_network('169.254.0.0/16'),   # link-local
    ipaddress.ip_network('::1/128'),          # IPv6 localhost
    ipaddress.ip_network('fc00::/7'),         # IPv6 private
]

def is_safe_url(url: str) -> bool:
    """Valida se URL não aponta para recursos internos (proteção SSRF)"""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        
        if not host:
            logger.warning(f"URL sem hostname: {url}")
            return False
        
        # Bloqueia hostnames suspeitos
        suspicious_hosts = ['metadata.google.internal', 'instance-data', 'localhost']
        if any(sus in host.lower() for sus in suspicious_hosts):
            logger.warning(f"Hostname suspeito bloqueado: {host}")
            return False
            
        # Tenta resolver como IP direto
        try:
            ip = ipaddress.ip_address(host)
            for network in BLOCKED_NETWORKS:
                if ip in network:
                    logger.warning(f"IP privado bloqueado: {ip}")
                    return False
        except ValueError:
            # Não é IP, é domínio - resolve DNS
            try:
                resolved_ip = socket.gethostbyname(host)
                ip = ipaddress.ip_address(resolved_ip)
                for network in BLOCKED_NETWORKS:
                    if ip in network:
                        logger.warning(f"Domínio resolve para IP privado: {host} -> {ip}")
                        return False
            except socket.gaierror as e:
                logger.error(f"Erro ao resolver DNS para {host}: {e}")
                return False
            except Exception as e:
                logger.error(f"Erro inesperado ao validar {host}: {e}")
                return False
                
        return True
    except Exception as e:
        logger.error(f"Erro ao validar segurança da URL: {e}", exc_info=True)
        return False


def sanitize_url_for_log(url: str) -> str:
    """Remove query params e fragmentos dos logs (proteção de dados sensíveis)"""
    try:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    except Exception:
        return "[URL inválida]"

# ============================================================

app = FastAPI(title="Validador de Links", version="2.0.1")

# ========== ADICIONE AQUI (LOGO APÓS app = FastAPI) ==========

# Rate Limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Trusted Host Middleware
app.add_middleware(
    TrustedHostMiddleware, 
    allowed_hosts=[
        "vitorroman.com.br", 
        "www.vitorroman.com.br",
        "api.vitorroman.com.br", 
        "localhost",
        "127.0.0.1"
    ]
)

# ============================================================

# CORS: liberar front local
DEBUG = os.getenv("DEBUG", "false").lower() == "true"

ALLOWED_ORIGINS = [
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:8088",
    "http://127.0.0.1:8088",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "https://www.vitorroman.com.br",
    "https://vitorroman.com.br",
    "https://api.vitorroman.com.br",
]

if DEBUG:
    ALLOWED_ORIGINS.append("null")
    logger.warning("⚠️  MODO DEBUG: CORS liberado para file://")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Adiciona headers de segurança em todas as respostas"""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    
    # HSTS apenas em produção
    if not DEBUG:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    
    return response


DEFAULT_TIMEOUT = httpx.Timeout(15.0, connect=15.0, read=15.0, write=15.0)
UA = "LinkChecker/2.0 (+https) - like curl/8.x;"

# Inicializa gerenciador de APIs
security_apis = api_integrations.SecurityAPIs()

# =========================
# Schemas
# =========================

class ValidateRequest(BaseModel):
    url: HttpUrl

    
    @validator('url')
    def validate_url_scheme(cls, v):
        """Valida esquema e tamanho da URL"""
        if v.scheme not in ['http', 'https']:
            raise ValueError('Apenas http:// e https:// são permitidos')
        
        url_str = str(v)
        if len(url_str) > 2048:
            raise ValueError('URL muito longa (máximo 2048 caracteres)')
        
        # Bloqueia URLs com caracteres suspeitos
        suspicious_chars = ['<', '>', '{', '}', '|', '\\', '^', '`']
        if any(char in url_str for char in suspicious_chars):
            raise ValueError('URL contém caracteres inválidos')
        
        return v
    

class ValidateResponse(BaseModel):
    verdict: str
    notes: str
    url_analisada: str
    dominio_idade_dias: Optional[int] = None
    tls: Dict[str, Any]
    hsts: Dict[str, Any]
    security_headers: Dict[str, Any]
    dnssec: Dict[str, Any]
    mixed_content: Dict[str, Any]
    http_status: Dict[str, Any]
    url_clean: Dict[str, Any]
    security_apis: Dict[str, Any]


# =========================
# Utilidades
# =========================

def normalize_headers(headers: httpx.Headers | Dict[str, str]) -> Dict[str, str]:
    """Normaliza headers para dict lowercase"""
    if isinstance(headers, httpx.Headers):
        base = dict(headers)
    else:
        base = dict(headers)
    return {k.lower(): v for k, v in base.items()}


def fetch_url(url: str) -> Dict[str, Any]:
    """Faz requisição HTTP(s) com httpx + tratamento de erros"""
   
    # Validação SSRF
    if not is_safe_url(url):
        logger.warning(f"🚫 URL bloqueada por segurança: {sanitize_url_for_log(url)}")
        return {
            "status_code": None,
            "error": "URL bloqueada por questões de segurança (possível SSRF)",
            "error_type": "SecurityError",
            "error_details": "A URL aponta para um recurso interno ou privado",
            "source": "Security validation",
            "url_final": url,
            "headers": {},
            "body_preview": "",
        }
    


    
    headers = {"User-Agent": UA}
    
    try:
        with httpx.Client(
            timeout=DEFAULT_TIMEOUT, 
            follow_redirects=True, 
            headers=headers
        ) as client:
            r = client.get(url)
            
            final = {
                "status_code": r.status_code,
                "url_final": str(r.url),
                "headers": normalize_headers(r.headers),
                "http_version": "HTTP/2" if r.http_version == "HTTP/2" else "HTTP/1.1",
                "source": "HTTP request",
                "error": None,
            }
            
            if r.headers.get("content-type", "").startswith("text/"):
                final["body_preview"] = r.text[:200000]
            else:
                final["body_preview"] = ""
            
            return final
            
    except httpx.ConnectError as e:
        logger.error(f"Erro de conexão para {url}: {e}")
        return {
            "status_code": None,
            "error": f"Não foi possível conectar ao site",
            "error_type": "ConnectError",
            "error_details": str(e),
            "source": "HTTP request failed",
            "url_final": url,
            "headers": {},
            "body_preview": "",
        }
    except httpx.TimeoutException as e:
        logger.error(f"Timeout para {url}: {e}")
        return {
            "status_code": None,
            "error": "Site demorou muito para responder (timeout)",
            "error_type": "TimeoutException",
            "error_details": str(e),
            "source": "HTTP request failed",
            "url_final": url,
            "headers": {},
            "body_preview": "",
        }
    except httpx.HTTPStatusError as e:
        logger.error(f"Erro HTTP para {url}: {e}")
        return {
            "status_code": e.response.status_code if e.response else None,
            "error": f"Erro HTTP {e.response.status_code if e.response else 'desconhecido'}",
            "error_type": "HTTPStatusError",
            "error_details": str(e),
            "source": "HTTP request failed",
            "url_final": url,
            "headers": normalize_headers(e.response.headers) if e.response else {},
            "body_preview": "",
        }
    except Exception as e:
        logger.error(f"Erro inesperado para {url}: {e}", exc_info=True)
        return {
            "status_code": None,
            "error": "Erro inesperado ao acessar o site",
            "error_type": "UnknownError",
            "error_details": str(e),
            "source": "HTTP request failed",
            "url_final": url,
            "headers": {},
            "body_preview": "",
        }


def tls_details(host: str, port: int = 443) -> Dict[str, Any]:
    """Faz handshake TLS com CA bundle do certifi"""
    details: Dict[str, Any] = {
        "valid": False,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "version": None,
        "serial_number": None,
        "san": [],
        "protocol": None,
        "cipher": None,
        "error": None,
        "verified": False,
    }

    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    cert = None

    try:
        with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT.connect) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                details["protocol"] = ssock.version()
                details["cipher"] = ssock.cipher()
                details["valid"] = True
                details["verified"] = True
    except Exception as e:
        details["error"] = str(e)
        logger.warning(f"TLS verification failed for {host}: {e}")
        
        # Fallback: tenta obter certificado SEM verificação (apenas para info)
        # IMPORTANTE: não marca como "valid" = True neste caso
        try:
            ctx_fallback = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT.connect) as sock:
                with ctx_fallback.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    details["protocol"] = ssock.version()
                    details["cipher"] = ssock.cipher()
                    details["verified"] = False
                    details["error"] = f"{details['error']} (certificado obtido SEM verificação - não confiável)"
        except Exception as e2:
            details["error"] = f"{details['error']} | fallback: {e2}"
            logger.error(f"TLS fallback failed for {host}: {e2}")
            return details

    # Parse do certificado (se obtido)
    if cert:
        details["issuer"] = dict(x[0] for x in cert.get("issuer", []))
        details["subject"] = dict(x[0] for x in cert.get("subject", []))
        details["version"] = cert.get("version")
        details["serial_number"] = cert.get("serialNumber")

        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        fmt = "%b %d %H:%M:%S %Y %Z"
        try:
            if not_before:
                details["not_before"] = datetime.strptime(not_before, fmt).isoformat()
            if not_after:
                details["not_after"] = datetime.strptime(not_after, fmt).isoformat()
        except Exception as e:
            error_msg = f"Erro ao parsear datas do certificado: {e}"
            details["error"] = f"{details.get('error', '')} {error_msg}".strip()
            logger.error(f"Date parsing error for {host}: {e}")

        san = []
        for ext in cert.get("subjectAltName", []):
            if ext[0] == "DNS":
                san.append(ext[1])
        details["san"] = san

    return details


def parse_hsts(headers: Dict[str, str]) -> Dict[str, Any]:
    """Analisa o header Strict-Transport-Security"""
    hsts_raw = headers.get("strict-transport-security")
    if not hsts_raw:
        return {
            "present": False,
            "max_age": None,
            "include_subdomains": False,
            "preload": False,
            "raw": None,
        }

    parts = [p.strip() for p in hsts_raw.split(";")]
    max_age = None
    include_subdomains = False
    preload = False

    for p in parts:
        if p.lower().startswith("max-age="):
            try:
                max_age = int(p.split("=", 1)[1])
            except ValueError:
                max_age = None
        elif p.lower() == "includesubdomains":
            include_subdomains = True
        elif p.lower() == "preload":
            preload = True

    return {
        "present": True,
        "max_age": max_age,
        "include_subdomains": include_subdomains,
        "preload": preload,
        "raw": hsts_raw,
    }


def check_security_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """Verifica presença de cabeçalhos de segurança"""
    expected = [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "strict-transport-security",
    ]

    result = {}
    for h in expected:
        result[h] = headers.get(h)

    return {
        "present": {k: v for k, v in result.items() if v is not None},
        "missing": [k for k, v in result.items() if v is None],
    }


def check_mixed_content(preview: str, final_url: str) -> Dict[str, Any]:
    """Analisa se há conteúdo misto óbvio"""
    parsed = urlparse(final_url)
    if parsed.scheme != "https":
        return {
            "https": False,
            "mixed_content_suspected": False,
            "details": "URL final não é HTTPS",
        }

    pattern = re.compile(r"(?i)\bhttp://[^\s\"'>]+")
    matches = pattern.findall(preview or "")

    return {
        "https": True,
        "mixed_content_suspected": len(matches) > 0,
        "examples": matches[:20],
    }


def whois_rdap_domain_age(domain: str) -> Optional[int]:
    """Obtém idade do domínio via RDAP com múltiplas fontes"""
    
    # Remove 'www.' se presente
    clean_domain = domain.replace("www.", "")
    
    # Lista de servidores RDAP para tentar
    rdap_urls = [
        f"https://rdap.org/domain/{clean_domain}",
        f"https://rdap.verisign.com/com/v1/domain/{clean_domain}",
        f"https://rdap.registro.br/domain/{clean_domain}",  # Para .br
    ]
    
    headers = {"User-Agent": UA}
    timeout = httpx.Timeout(5.0, connect=5.0)  # Timeout menor
    
    for rdap_url in rdap_urls:
        try:
            logger.debug(f"Tentando RDAP: {rdap_url}")
            
            with httpx.Client(timeout=timeout, headers=headers) as client:
                r = client.get(rdap_url)
                
                if r.status_code != 200:
                    logger.debug(f"RDAP {rdap_url} retornou {r.status_code}")
                    continue
                    
                data = r.json()
                
                # Procura data de criação nos eventos
                events = data.get("events") or []
                created_str = None
                
                for ev in events:
                    ev_action = (ev.get("eventAction") or "").lower()
                    if ev_action in ("registration", "creation", "registered"):
                        created_str = ev.get("eventDate")
                        if created_str:
                            break
                
                # Fallback: procura em outros campos
                if not created_str:
                    created_str = data.get("createdDate") or data.get("registrationDate")
                
                if not created_str:
                    logger.debug(f"RDAP {rdap_url}: nenhuma data de criação encontrada")
                    continue
                
                # Parse da data
                try:
                    # Remove timezone 'Z' e converte
                    created_dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                    now = datetime.now(timezone.utc)
                    age_days = (now - created_dt).days
                    
                    logger.info(f"✅ Idade do domínio {clean_domain}: {age_days} dias (fonte: {rdap_url})")
                    return age_days
                    
                except Exception as e:
                    logger.debug(f"Erro ao parsear data '{created_str}': {e}")
                    continue
                    
        except httpx.TimeoutException:
            logger.debug(f"⏱️ Timeout ao consultar {rdap_url}")
            continue
        except httpx.HTTPError as e:
            logger.debug(f"❌ Erro HTTP ao consultar {rdap_url}: {e}")
            continue
        except Exception as e:
            logger.debug(f"⚠️ Erro inesperado ao consultar {rdap_url}: {e}")
            continue
    
    # Se chegou aqui, nenhuma fonte funcionou
    logger.info(f"❌ Não foi possível determinar idade do domínio {clean_domain} via RDAP")
    return None
    
def check_dnssec(domain: str) -> Dict[str, Any]:
    """Checagem simplificada de DNSSEC"""
    result = {
        "dnssec_possible": False,
        "details": "Não foi possível determinar com precisão.",
    }

    if domain.endswith((".gov", ".gov.br", ".bank")):
        result["dnssec_possible"] = True
        result["details"] = "Domínio em TLD com alta probabilidade de DNSSEC habilitado."

    return result


def clean_url(url: str) -> Dict[str, Any]:
    """Normaliza e verifica a URL"""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="URL deve começar com http:// ou https://")

    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if not host:
        raise HTTPException(status_code=400, detail="Host inválido na URL.")

    return {
        "scheme": parsed.scheme,
        "host": host,
        "port": port,
        "path": parsed.path or "/",
        "query": parsed.query,
        "fragment": parsed.fragment,
        "netloc": parsed.netloc,
    }


def analyze_url(url: str) -> ValidateResponse:
    """Função principal de análise"""
 
    logger.info(f"Analisando {sanitize_url_for_log(url)}")
    

    url_info = clean_url(url)
    host = url_info["host"]
    scheme = url_info["scheme"]

    # Fetch HTTP
    http_info = fetch_url(url)

    # Se site inacessível, retorna com veredito "atenção" (não "erro")
    if http_info.get("error"):
        logger.warning(f"Site inacessível: {url} - {http_info['error']}")
        
        return ValidateResponse(
            verdict="atenção",  # Alterado de "erro" para "atenção"
            notes=f"⚠️ {http_info['error']}. Não foi possível analisar o site completamente.",
            url_analisada=url,
            dominio_idade_dias=None,
            tls={"valid": False, "verified": False, "error": http_info.get("error_details", "Site inacessível")},
            hsts={"present": False},
            security_headers={"present": {}, "missing": []},
            dnssec=check_dnssec(host),
            mixed_content={"https": False, "mixed_content_suspected": False},
            http_status=http_info,
            url_clean=url_info,
            security_apis={
                "all_checks": {},
                "priority": {
                    "source": "N/A",
                    "status": "Site inacessível",
                    "details": http_info["error"],
                    "safe": None
                },
                "summary": "Não foi possível verificar"
            },
        )

    # TLS
    if scheme == "https":
        tls_info = tls_details(host, 443)
    else:
        tls_info = {
            "valid": False,
            "verified": False,
            "error": "Conexão não é HTTPS; TLS não se aplica.",
        }

    hsts_info = parse_hsts(http_info["headers"])
    sec_headers = check_security_headers(http_info["headers"])
    mixed_info = check_mixed_content(http_info.get("body_preview", ""), http_info["url_final"])
    dominio_idade = whois_rdap_domain_age(host)
    dnssec_info = check_dnssec(host)

    # APIs de Segurança
    api_results = security_apis.check_all(url)

    # Monta veredito
    notas = []
    
    priority = api_results.get("priority", {})
    if priority.get("safe") is False:
        notas.append(f"🚨 {priority['source']}: {priority['status']} - {priority['details']}")
    elif priority.get("safe") is True:
        notas.append(f"✅ {priority['source']}: {priority['status']} - {priority['details']}")

    # Considera "verified" além de "valid"
    if tls_info.get("valid") and tls_info.get("verified"):
        notas.append("Conexão HTTPS válida (certificado verificado).")
    elif tls_info.get("valid") and not tls_info.get("verified"):
        notas.append("Conexão HTTPS presente, mas certificado NÃO foi verificado com sucesso.")
    else:
        notas.append("Conexão HTTPS pode não ser confiável ou não é HTTPS.")

    if hsts_info["present"]:
        notas.append("Site utiliza HSTS.")
    else:
        notas.append("Site não envia HSTS.")

    if dominio_idade is not None:
        if dominio_idade < 30:
            notas.append(f"Domínio muito recente ({dominio_idade} dias) — atenção redobrada.")
        elif dominio_idade < 365:
            notas.append(f"Domínio relativamente novo ({dominio_idade} dias).")
        else:
            notas.append(f"Domínio com {dominio_idade} dias — estabelecido.")

    # Veredito final
    if priority.get("safe") is False:
        verdict = "suspeito"
    elif not tls_info.get("verified"):  # Alterado: verifica "verified" em vez de apenas "valid"
        verdict = "atenção"
    elif mixed_info["mixed_content_suspected"] or (dominio_idade is not None and dominio_idade < 30):
        verdict = "atenção"
    else:
        verdict = "provavelmente_ok"

    return ValidateResponse(
        verdict=verdict,
        notes=" ".join(notas),
        url_analisada=http_info["url_final"],
        dominio_idade_dias=dominio_idade,
        tls=tls_info,
        hsts=hsts_info,
        security_headers=sec_headers,
        dnssec=dnssec_info,
        mixed_content=mixed_info,
        http_status=http_info,
        url_clean=url_info,
        security_apis=api_results,
    )


# =========================
# Rotas FastAPI
# =========================

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "app": "link-checker", "version": "2.0.1"}


@app.post("/validar_link", response_model=ValidateResponse)
async def validar_link(payload: ValidateRequest):
    """Endpoint principal: recebe uma URL e retorna análise completa"""
    try:
        result = analyze_url(str(payload.url))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erro ao processar {payload.url}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Erro interno: {e}") from e

    try:
        logdb.log_request(
            url=str(payload.url),
            verdict=result.verdict,
            notes=result.notes,
            ts=datetime.now(timezone.utc).isoformat(),
        )
    except Exception as e:
        logger.error(f"Erro ao logar: {e}", exc_info=True)

    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)


@app.on_event("startup")
async def startup_event():
    """Inicialização do app"""
    logger.info("🚀 Link Seguro iniciando...")
    logger.info(f"   DEBUG mode: {DEBUG}")
    logger.info("🔑 Verificando API Keys:")
    logger.info(f"   OTX: {'✅' if os.getenv('OTX_API_KEY') else '❌'}")
    logger.info(f"   Google: {'✅' if os.getenv('GOOGLE_SAFE_BROWSING_KEY') else '❌'}")
    logger.info(f"   URLScan: {'✅' if os.getenv('URLSCAN_API_KEY') else '❌'}")
    logger.info(f"   VirusTotal: {'✅' if os.getenv('VIRUSTOTAL_API_KEY') else '❌'}")