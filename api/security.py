"""
Módulo de segurança centralizado
"""
import ipaddress
import socket
import logging
from urllib.parse import urlparse
from typing import List

logger = logging.getLogger(__name__)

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

SUSPICIOUS_HOSTS = [
    'metadata.google.internal',
    'instance-data',
    'localhost',
    '169.254.169.254',  # AWS metadata
    'metadata.azure.com',  # Azure metadata
]


def is_safe_url(url: str) -> bool:
    """
    Valida se URL não aponta para recursos internos (proteção SSRF)
    
    Args:
        url: URL a ser validada
        
    Returns:
        True se URL é segura, False caso contrário
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        
        if not host:
            logger.warning(f"URL sem hostname: {url}")
            return False
        
        # Bloqueia hostnames suspeitos
        if any(sus in host.lower() for sus in SUSPICIOUS_HOSTS):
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
    """
    Remove query params e fragmentos dos logs (proteção de dados sensíveis)
    
    Args:
        url: URL a ser sanitizada
        
    Returns:
        URL sanitizada sem query params e fragmentos
    """
    try:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    except Exception:
        return "[URL inválida]"


def validate_url_format(url: str) -> tuple[bool, str]:
    """
    Valida formato básico da URL
    
    Args:
        url: URL a ser validada
        
    Returns:
        Tupla (is_valid, error_message)
    """
    if len(url) > 2048:
        return False, "URL muito longa (máximo 2048 caracteres)"
    
    suspicious_chars = ['<', '>', '{', '}', '|', '\\', '^', '`']
    if any(char in url for char in suspicious_chars):
        return False, "URL contém caracteres inválidos"
    
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ['http', 'https']:
            return False, "Apenas http:// e https:// são permitidos"
    except Exception as e:
        return False, f"Formato de URL inválido: {e}"
    
    return True, ""