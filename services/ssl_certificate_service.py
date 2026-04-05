import httpx
import logging
from datetime import datetime, timedelta
from models import SslCertificateAnalysis, TrustStatus
import json

logger = logging.getLogger(__name__)

class SslCertificateService:
    
    CRT_SH_URL = "https://crt.sh"
    
    @staticmethod
    async def analyze(domain: str) -> SslCertificateAnalysis:
        """
        Query crt.sh for SSL certificate history (FREE, no key needed)
        """
        
        analysis = SslCertificateAnalysis(
            domain=domain,
            status=TrustStatus.UNKNOWN,
            risk_score=0,
            has_ssl=False
        )
        
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                # Query crt.sh for this domain
                response = await client.get(
                    f"{SslCertificateService.CRT_SH_URL}/",
                    params={"q": domain, "output": "json"}
                )
                
                if response.status_code != 200:
                    logger.warning(f"crt.sh lookup failed for {domain}")
                    analysis.flags.append("No SSL certificates found (no HTTPS?)")
                    analysis.risk_score = 5  # No HTTPS = risk
                    analysis.flags.append("Domain does not use HTTPS")
                    return analysis
                
                certs = response.json()
                
                if not certs:
                    analysis.flags.append("No SSL certificates found")
                    analysis.risk_score = 5
                    return analysis
                
                analysis.has_ssl = True
                
                # Get most recent certificate
                latest_cert = sorted(
                    certs,
                    key=lambda x: x.get("not_before", ""),
                    reverse=True
                )[0]
                
                # Parse dates
                try:
                    issued_date = datetime.fromisoformat(
                        latest_cert.get("not_before", "").replace("Z", "+00:00")
                    )
                    expiry_date = datetime.fromisoformat(
                        latest_cert.get("not_after", "").replace("Z", "+00:00")
                    )
                    
                    analysis.issued_date = issued_date
                    analysis.expiry_date = expiry_date
                    
                    # Certificate age
                    cert_age = datetime.now(issued_date.tzinfo) - issued_date
                    analysis.cert_age_days = cert_age.days
                    
                    # Very new cert (< 30 days) = suspicious
                    if analysis.cert_age_days < 30:
                        analysis.cert_too_new = True
                        analysis.risk_score += 8
                        analysis.flags.append(
                            f"Certificate issued only {analysis.cert_age_days} days ago"
                        )
                    
                    # Expiring soon
                    expiry_delta = expiry_date - datetime.now(expiry_date.tzinfo)
                    if expiry_delta.days < 30:
                        analysis.cert_expiring_soon = True
                        analysis.risk_score += 3
                        analysis.flags.append("Certificate expiring soon (< 30 days)")
                
                except Exception as e:
                    logger.warning(f"Could not parse cert dates: {e}")
                
                # Check certificate issuer
                issuer_cn = latest_cert.get("issuer_ca_id", "")
                issuer_name = latest_cert.get("name_value", "")
                
                # Detect free CAs
                if "Let's Encrypt" in str(issuer_name):
                    analysis.is_free_ca = True
                    analysis.certificate_issuer = "Let's Encrypt"
                    # Let's Encrypt alone isn't bad, but combined with other factors...
                elif "Cloudflare" in str(issuer_name):
                    analysis.is_free_ca = True
                    analysis.certificate_issuer = "Cloudflare"
                else:
                    analysis.certificate_issuer = issuer_name
                
                # Check for wildcard
                if "*" in domain or latest_cert.get("name_value", "").count("*") > 0:
                    analysis.wildcard_cert = True
                
                # Check for multiple domains on same cert (phishing farm indicator)
                subject_alt_names = latest_cert.get("name_value", "").split(", ")
                analysis.subject_alt_names = subject_alt_names
                
                if len(subject_alt_names) > 20:  # Suspiciously many domains
                    analysis.multiple_domains_on_cert = True
                    analysis.risk_score += 7
                    analysis.flags.append(
                        f"Certificate covers {len(subject_alt_names)} domains (phishing farm indicator)"
                    )
                elif len(subject_alt_names) > 5:
                    analysis.risk_score += 2
                
                analysis.status = TrustStatus.SUSPICIOUS if analysis.risk_score > 5 else TrustStatus.VERIFIED
        
        except httpx.HTTPError as e:
            logger.error(f"HTTP error querying crt.sh: {e}")
            analysis.flags.append(f"SSL certificate lookup error: {str(e)}")
            analysis.status = TrustStatus.UNKNOWN
        
        except json.JSONDecodeError:
            logger.error(f"Invalid JSON response from crt.sh for {domain}")
            analysis.status = TrustStatus.UNKNOWN
        
        except Exception as e:
            logger.error(f"Unexpected error in SSL analysis: {e}")
            analysis.status = TrustStatus.UNKNOWN
        
        # Cap at 15
        analysis.risk_score = min(analysis.risk_score, 15)
        
        return analysis
