import asyncio
import logging
import time
from datetime import datetime
from urllib.parse import urlparse
from typing import Optional

from models import (
    SourceCredibilityRequest,
    SourceCredibilityResponse,
    RiskLevel,
    TrustStatus
)
from services.whois_service import WhoisService
from services.dns_history_service import DnsHistoryService
from services.ssl_certificate_service import SslCertificateService
from services.ip_geolocation_service import IpGeolocationService
from services.security_headers_service import SecurityHeadersService
from services.user_reputation_service import UserReputationService

logger = logging.getLogger(__name__)

class SourceCredibilityOrchestrator:
    
    @staticmethod
    async def analyze(request: SourceCredibilityRequest) -> SourceCredibilityResponse:
        """
        Master function: Orchestrate all analyses in parallel
        """
        
        start_time = time.time()
        
        # Extract domain from URL if needed
        domain = request.domain
        if not domain and request.url:
            domain = urlparse(str(request.url)).netloc
        
        if not domain:
            raise ValueError("Either URL or domain must be provided")
        
        # Clean domain (remove www)
        domain = domain.replace("www.", "")
        
        logger.info(f"Starting source credibility analysis for: {domain}")
        
        # Run all analyses in PARALLEL
        try:
            whois_task = WhoisService.analyze(domain)
            dns_task = DnsHistoryService.analyze(domain)
            ssl_task = SslCertificateService.analyze(domain)
            ip_task = IpGeolocationService.analyze(domain, claimed_origin=None)
            headers_task = SecurityHeadersService.analyze(domain)
            
            # Run in parallel
            (
                whois_analysis,
                dns_analysis,
                ssl_analysis,
                ip_analysis,
                headers_analysis
            ) = await asyncio.gather(
                whois_task,
                dns_task,
                ssl_task,
                ip_task,
                headers_task,
                return_exceptions=False
            )
            
            # Optional: Sherlock username search
            user_analysis = None
            if request.username or request.source_account:
                username = request.username or request.source_account
                user_analysis = await UserReputationService.analyze(username)
            
        except Exception as e:
            logger.error(f"Error during parallel analysis: {e}")
            raise
        
        # Calculate raw risk score (sum of all sub-scores)
        raw_risk_score = (
            whois_analysis.risk_score +
            dns_analysis.risk_score +
            ssl_analysis.risk_score +
            ip_analysis.risk_score +
            headers_analysis.risk_score
        )
        
        # Optional: add user analysis
        if user_analysis:
            raw_risk_score += user_analysis.risk_score
        
        # Convert raw score (0-100) to trust score (100-0)
        # Higher trust score = more trustworthy
        trust_score = max(0, 100 - raw_risk_score)
        
        # Determine risk level
        if raw_risk_score >= 60:
            risk_level = RiskLevel.HIGH
            trust_status = TrustStatus.HIGH_RISK
            confidence = 0.90
        elif raw_risk_score >= 40:
            risk_level = RiskLevel.MEDIUM
            trust_status = TrustStatus.SUSPICIOUS
            confidence = 0.85
        else:
            risk_level = RiskLevel.LOW
            trust_status = TrustStatus.VERIFIED
            confidence = 0.80
        
        # Collect all flags
        all_flags = (
            whois_analysis.flags +
            dns_analysis.flags +
            ssl_analysis.flags +
            ip_analysis.flags +
            headers_analysis.flags +
            (user_analysis.flags if user_analysis else [])
        )
        
        # Compile all risks
        all_risks = [
            {"component": "WHOIS", "score": whois_analysis.risk_score, "flags": whois_analysis.flags},
            {"component": "DNS_History", "score": dns_analysis.risk_score, "flags": dns_analysis.flags},
            {"component": "SSL_Certificate", "score": ssl_analysis.risk_score, "flags": ssl_analysis.flags},
            {"component": "IP_Geolocation", "score": ip_analysis.risk_score, "flags": ip_analysis.flags},
            {"component": "Security_Headers", "score": headers_analysis.risk_score, "flags": headers_analysis.flags},
        ]
        
        if user_analysis:
            all_risks.append({
                "component": "User_Reputation",
                "score": user_analysis.risk_score,
                "flags": user_analysis.flags
            })
        
        # Generate human-readable summary
        summary = SourceCredibilityOrchestrator._generate_summary(
            domain=domain,
            risk_level=risk_level,
            all_flags=all_flags
        )
        
        # Recommendation
        if risk_level == RiskLevel.CRITICAL:
            recommendation = "AVOID"
        elif risk_level == RiskLevel.HIGH:
            recommendation = "AVOID"
        elif risk_level == RiskLevel.MEDIUM:
            recommendation = "VERIFY"
        else:
            recommendation = "TRUSTED"
        
        # Duration
        duration_ms = (time.time() - start_time) * 1000
        
        # Build response
        response = SourceCredibilityResponse(
            domain=domain,
            url=str(request.url) if request.url else None,
            risk_level=risk_level,
            trust_status=trust_status,
            confidence=confidence,
            trust_score=trust_score,
            raw_risk_score=raw_risk_score,
            whois_analysis=whois_analysis,
            dns_history_analysis=dns_analysis,
            ssl_analysis=ssl_analysis,
            ip_geolocation_analysis=ip_analysis,
            security_headers_analysis=headers_analysis,
            user_reputation_analysis=user_analysis,
            all_flags=all_flags,
            all_risks=all_risks,
            summary=summary,
            recommendation=recommendation,
            analysis_timestamp=datetime.now(),
            analysis_duration_ms=duration_ms
        )
        
        logger.info(f"Analysis complete for {domain}: trust_score={trust_score}, confidence={confidence}")
        
        return response
    
    @staticmethod
    def _generate_summary(
        domain: str,
        risk_level: RiskLevel,
        all_flags: list
    ) -> str:
        """
        Generate human-readable summary
        """
        
        if risk_level == RiskLevel.CRITICAL:
            return (
                f"⚠️ CRITICAL: Domain '{domain}' poses a severe threat. "
                f"Do not interact with this site. "
                f"{len(all_flags)} risk indicators detected."
            )
        
        elif risk_level == RiskLevel.HIGH:
            top_flags = all_flags[:3]
            flag_text = "; ".join(top_flags)
            return (
                f"⚠️ HIGH RISK: Domain '{domain}' shows multiple suspicious indicators. "
                f"Key concerns: {flag_text}. "
                f"Verify independently before trusting content from this source."
            )
        
        elif risk_level == RiskLevel.MEDIUM:
            return (
                f"⚠️ SUSPICIOUS: Domain '{domain}' has some concerning characteristics. "
                f"Exercise caution. {len(all_flags)} potential issues detected. "
                f"Recommend independent verification."
            )
        
        else:  # LOW
            return (
                f"✅ VERIFIED: Domain '{domain}' appears legitimate. "
                f"No major red flags detected. "
                f"Proceed with normal trust levels."
            )
