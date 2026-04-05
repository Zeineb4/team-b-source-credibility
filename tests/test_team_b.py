import pytest
import asyncio
from datetime import datetime
from httpx import AsyncClient

from main import app
from models import SourceCredibilityRequest

# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture
async def client():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        yield ac

# ============================================================================
# BASIC TESTS
# ============================================================================

@pytest.mark.asyncio
async def test_health_check(client):
    """Test health endpoint"""
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

@pytest.mark.asyncio
async def test_root_endpoint(client):
    """Test root endpoint"""
    response = await client.get("/")
    assert response.status_code == 200
    assert "service" in response.json()

@pytest.mark.asyncio
async def test_scoring_docs(client):
    """Test scoring documentation endpoint"""
    response = await client.get("/api/docs/scoring")
    assert response.status_code == 200
    data = response.json()
    assert "trust_score_breakdown" in data
    assert "scoring_components" in data

# ============================================================================
# ANALYSIS TESTS
# ============================================================================

@pytest.mark.asyncio
async def test_analyze_trusted_domain(client):
    """Test analysis of a known trusted domain"""
    request = SourceCredibilityRequest(
        domain="bbc.com"
    )
    
    response = await client.post(
        "/api/analyze-source",
        json=request.dict()
    )
    
    assert response.status_code == 200
    data = response.json()
    
    # BBC should be trusted
    assert data["trust_score"] >= 60
    assert data["risk_level"] == "LOW"
    assert data["recommendation"] in ["TRUSTED", "VERIFY"]

@pytest.mark.asyncio
async def test_analyze_suspicious_domain(client):
    """Test analysis of a suspicious domain"""
    request = SourceCredibilityRequest(
        domain="reuter-news.com"
    )
    
    response = await client.post(
        "/api/analyze-source",
        json=request.dict()
    )
    
    assert response.status_code == 200

@pytest.mark.asyncio
async def test_analyze_with_url(client):
    """Test analysis with full URL"""
    request = SourceCredibilityRequest(
        url="https://example.com/article"
    )
    
    response = await client.post(
        "/api/analyze-source",
        json=request.model_dump()
    )
    
    assert response.status_code == 200
    assert "example.com" in response.json()["domain"]

@pytest.mark.asyncio
async def test_missing_input(client):
    """Test error handling for missing input"""
    request = SourceCredibilityRequest()
    
    response = await client.post(
        "/api/analyze-source",
        json=request.dict()
    )
    
    assert response.status_code == 400

# ============================================================================
# COMPONENT TESTS
# ============================================================================

@pytest.mark.asyncio
async def test_whois_analysis():
    """Test WHOIS analysis independently"""
    from services.whois_service import WhoisService
    
    result = await WhoisService.analyze("github.com")
    
    assert result.domain == "github.com"
    assert result.registered_date is not None
    assert result.domain_age_days >= 0
    assert 0 <= result.risk_score <= 20

@pytest.mark.asyncio
async def test_dns_history_analysis():
    """Test DNS history analysis"""
    from services.dns_history_service import DnsHistoryService
    
    result = await DnsHistoryService.analyze("google.com")
    
    assert result.domain == "google.com"
    assert len(result.historical_ips) > 0
    assert 0 <= result.risk_score <= 15

@pytest.mark.asyncio
async def test_ssl_analysis():
    """Test SSL certificate analysis"""
    from services.ssl_certificate_service import SslCertificateService
    
    result = await SslCertificateService.analyze("google.com")
    
    assert result.domain == "google.com"
    assert result.has_ssl == True
    assert 0 <= result.risk_score <= 15

@pytest.mark.asyncio
async def test_ip_geolocation_analysis():
    """Test IP geolocation analysis"""
    from services.ip_geolocation_service import IpGeolocationService
    
    result = await IpGeolocationService.analyze("google.com")
    
    assert result.ip_address != "unknown"
    assert result.country is not None
    assert 0 <= result.risk_score <= 10



@pytest.mark.asyncio
async def test_security_headers_analysis():
    """Test HTTP security headers analysis"""
    from services.security_headers_service import SecurityHeadersService
    
    result = await SecurityHeadersService.analyze("google.com")
    
    assert result.domain == "google.com"
    assert result.headers_grade is not None
    assert 0 <= result.risk_score <= 10

# ============================================================================
# BATCH TESTS
# ============================================================================

@pytest.mark.asyncio
async def test_batch_analysis(client):
    """Test batch analysis"""
    requests_list = [
        SourceCredibilityRequest(domain="google.com"),
        SourceCredibilityRequest(domain="facebook.com"),
        SourceCredibilityRequest(domain="unknown-fake-site.xyz")
    ]
    
    response = await client.post(
        "/api/batch-analyze",
        json=[r.dict() for r in requests_list]
    )
    
    assert response.status_code == 200
    data = response.json()
    assert len(data["results"]) == 3

# ============================================================================
# EDGE CASES
# ============================================================================

@pytest.mark.asyncio
async def test_invalid_domain(client):
    """Test handling of invalid domain"""
    request = SourceCredibilityRequest(
        domain="not a valid domain !!! @@@@"
    )
    
    # Should handle gracefully (may not error, just have low confidence)
    response = await client.post(
        "/api/analyze-source",
        json=request.dict()
    )
    
    # Could be 400 or 200 with low confidence
    assert response.status_code in [200, 400]

@pytest.mark.asyncio
async def test_domain_with_www(client):
    """Test domain with www prefix (should be cleaned)"""
    request = SourceCredibilityRequest(
        domain="www.example.com"
    )
    
    response = await client.post(
        "/api/analyze-source",
        json=request.dict()
    )
    
    assert response.status_code == 200
    assert "www" not in response.json()["domain"]

# ============================================================================
# RUN TESTS
# ============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
