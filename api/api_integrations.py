
import os
import logging
from typing import Dict, Any
import httpx
from urllib.parse import urlparse, quote

logger = logging.getLogger(__name__)


class SecurityAPIs:
    """Gerenciador de APIs de segurança"""
    
    def __init__(self):
        self.otx_key = os.getenv("OTX_API_KEY")
        self.google_key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
        self.urlscan_key = os.getenv("URLSCAN_API_KEY")
        self.virustotal_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.timeout = httpx.Timeout(
            timeout=15.0,   # timeout total
            connect=10.0,   # conexão
            read=10.0,      # leitura
            write=5.0       # escrita
        )
    
    def check_google_safe_browsing(self, url: str) -> Dict[str, Any]:
        """Verifica URL no Google Safe Browsing API v4"""
        if not self.google_key:
            return {
                "error": "API key não configurada",
                "checked": False,
                "details": "Configure GOOGLE_SAFE_BROWSING_KEY no .env"
            }
        if len(url) > 2048:
            return {
                "error": "URL muito longa",
                "checked": False,
                "details": "URL excede 2048 caracteres"
            }
        
        try:
            api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.google_key}"
            
            payload = {
                "client": {
                    "clientId": "linkseguro",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(api_url, json=payload)
                
                if response.status_code == 200:
                    data = response.json()
                    
                    if not data or "matches" not in data:
                        return {
                            "safe": True,
                            "threats": [],
                            "checked": True,
                            "source": "Google Safe Browsing"
                        }
                    
                    threats = [match.get("threatType", "UNKNOWN") for match in data.get("matches", [])]
                    
                    return {
                        "safe": False,
                        "threats": threats,
                        "threat_count": len(threats),
                        "checked": True,
                        "source": "Google Safe Browsing"
                    }
                else:
                    error_body = response.text[:500]
                    logger.error(f"Google Safe Browsing HTTP {response.status_code}: {error_body}")
                    return {
                        "error": f"HTTP {response.status_code}",
                        "error_body": error_body,
                        "checked": False,
                        "details": "Verifique se a API está ativa no Google Cloud Console"
                    }
                    
        except httpx.TimeoutException as e:
            logger.error(f"Google Safe Browsing timeout: {e}")
            return {"error": "Timeout", "checked": False}
        except Exception as e:
            logger.error(f"Google Safe Browsing error: {e}", exc_info=True)
            return {"error": str(e), "checked": False}
    
    def check_virustotal(self, url: str) -> Dict[str, Any]:
        """Verifica URL no VirusTotal"""
        if not self.virustotal_key:
            return {"error": "API key não configurada", "checked": False}
        
        if len(url) > 2048:
            return {
                "error": "URL muito longa",
                "checked": False,
                "details": "URL excede 2048 caracteres"
            }
        
        try:
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            
            api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            headers = {
                "x-apikey": self.virustotal_key,
                "accept": "application/json"
            }
            
            with httpx.Client(timeout=self.timeout) as client:
                response = client.get(api_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    attributes = data.get("data", {}).get("attributes", {})
                    stats = attributes.get("last_analysis_stats", {})
                    
                    malicious = stats.get("malicious", 0)
                    suspicious = stats.get("suspicious", 0)
                    harmless = stats.get("harmless", 0)
                    undetected = stats.get("undetected", 0)
                    
                    total_engines = malicious + suspicious + harmless + undetected
                    
                    return {
                        "safe": malicious == 0 and suspicious == 0,
                        "malicious": malicious,
                        "suspicious": suspicious,
                        "harmless": harmless,
                        "undetected": undetected,
                        "total_engines": total_engines,
                        "checked": True,
                        "source": "VirusTotal"
                    }
                elif response.status_code == 404:
                    return {"error": "URL não encontrada no VirusTotal", "checked": False}
                else:
                    logger.error(f"VirusTotal HTTP {response.status_code}")
                    return {"error": f"HTTP {response.status_code}", "checked": False}
                    
        except Exception as e:
            logger.error(f"VirusTotal error: {e}", exc_info=True)
            return {"error": str(e), "checked": False}
    
    def check_otx(self, url: str) -> Dict[str, Any]:
        """Verifica URL/domínio no AlienVault OTX"""
        if not self.otx_key:
            return {"error": "API key não configurada", "checked": False}
        
        if len(url) > 2048:
            return {
                "error": "URL muito longa",
                "checked": False,
                "details": "URL excede 2048 caracteres"
            } 
        try:
            parsed = urlparse(url)
            domain = parsed.hostname or parsed.path
            
            api_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
            headers = {"X-OTX-API-KEY": self.otx_key}
            
            with httpx.Client(timeout=self.timeout) as client:
                response = client.get(api_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    pulse_count = data.get("pulse_info", {}).get("count", 0)
                    pulses = data.get("pulse_info", {}).get("pulses", [])
                    pulse_names = [p.get("name", "") for p in pulses[:5]]
                    
                    return {
                        "safe": pulse_count == 0,
                        "pulse_count": pulse_count,
                        "pulse_names": pulse_names,
                        "checked": True,
                        "source": "AlienVault OTX"
                    }
                else:
                    logger.error(f"OTX HTTP {response.status_code}")
                    return {"error": f"HTTP {response.status_code}", "checked": False}
                    
        except Exception as e:
            logger.error(f"OTX error: {e}", exc_info=True)
            return {"error": str(e), "checked": False}
    
    def check_urlscan(self, url: str) -> Dict[str, Any]:
        """Verifica URL no URLScan.io"""
        if len(url) > 2048:
            return {
                "error": "URL muito longa",
                "checked": False,
                "details": "URL excede 2048 caracteres"
            }

        try:
            parsed = urlparse(url)
            domain = parsed.hostname or parsed.path
            
            # Busca por domínio (mais confiável)
            search_url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
            
            headers = {}
            if self.urlscan_key:
                headers["API-Key"] = self.urlscan_key
            
            with httpx.Client(timeout=self.timeout) as client:
                response = client.get(search_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    results = data.get("results", [])
                    
                    if not results:
                        return {
                            "error": "Domínio não encontrado no URLScan",
                            "checked": False,
                            "details": "Domínio não foi escaneado ainda"
                        }
                    
                    latest = results[0]
                    verdicts = latest.get("verdicts", {})
                    overall = verdicts.get("overall", {})
                    
                    malicious = overall.get("malicious", False)
                    score = overall.get("score", 0)
                    
                    return {
                        "safe": not malicious and score == 0,
                        "malicious": malicious,
                        "score": score,
                        "screenshot": latest.get("screenshot"),
                        "scan_id": latest.get("_id"),
                        "checked": True,
                        "source": "URLScan.io"
                    }
                elif response.status_code == 400:
                    error_msg = response.json().get("message", "Bad Request") if response.headers.get("content-type") == "application/json" else "Bad Request"
                    logger.error(f"URLScan HTTP 400: {error_msg}")
                    return {
                        "error": f"HTTP 400: {error_msg}",
                        "checked": False,
                        "details": "Erro na sintaxe da query"
                    }
                else:
                    logger.error(f"URLScan HTTP {response.status_code}")
                    return {"error": f"HTTP {response.status_code}", "checked": False}
                    
        except Exception as e:
            logger.error(f"URLScan error: {e}", exc_info=True)
            return {"error": str(e), "checked": False}
    
    def check_all(self, url: str) -> Dict[str, Any]:
        """Executa todas as verificações"""
        logger.info(f"Verificando {url} nas APIs de segurança")
        
        results = {
            "google_safe_browsing": self.check_google_safe_browsing(url),
            "virustotal": self.check_virustotal(url),
            "otx": self.check_otx(url),
            "urlscan": self.check_urlscan(url),
        }
        
        priority_result = self._get_priority_result(results)
        
        return {
            "all_checks": results,
            "priority": priority_result,
            "summary": self._generate_summary(results)
        }
    
    def _get_priority_result(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Retorna o resultado mais relevante"""
        google = results.get("google_safe_browsing", {})
        if google.get("checked") and not google.get("safe"):
            return {
                "source": "Google Safe Browsing",
                "status": "Ameaça detectada",
                "details": f"{len(google.get('threats', []))} tipo(s) de ameaça",
                "safe": False
            }
        
        vt = results.get("virustotal", {})
        if vt.get("checked"):
            malicious = vt.get("malicious", 0)
            if malicious > 0:
                return {
                    "source": "VirusTotal",
                    "status": "Ameaça detectada",
                    "details": f"{malicious}/{vt.get('total_engines', 0)} engines detectaram ameaça",
                    "safe": False
                }
        
        otx = results.get("otx", {})
        if otx.get("checked") and not otx.get("safe"):
            return {
                "source": "AlienVault OTX",
                "status": "Indicadores de ameaça",
                "details": f"{otx.get('pulse_count', 0)} pulse(s)",
                "safe": False
            }
        
        urlscan = results.get("urlscan", {})
        if urlscan.get("checked") and not urlscan.get("safe"):
            return {
                "source": "URLScan.io",
                "status": "Conteúdo suspeito",
                "details": f"Score: {urlscan.get('score', 0)}",
                "safe": False
            }
        
        checked_count = sum(1 for r in results.values() if r.get("checked"))
        
        if checked_count > 0:
            return {
                "source": "Múltiplas fontes",
                "status": "Nenhuma ameaça detectada",
                "details": f"Verificado em {checked_count} base(s)",
                "safe": True
            }
        
        return {
            "source": "N/A",
            "status": "Não foi possível verificar",
            "details": "Erro ao consultar APIs",
            "safe": None
        }
    
    def _generate_summary(self, results: Dict[str, Any]) -> str:
        """Gera resumo textual"""
        checks = []
        for api_name, result in results.items():
            if result.get("checked"):
                safe = result.get("safe")
                status = "✅ Limpo" if safe else "⚠️ Ameaça detectada"
                checks.append(f"{api_name}: {status}")
        return " | ".join(checks) if checks else "Nenhuma verificação bem-sucedida" 