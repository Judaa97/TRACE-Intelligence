
from fastapi import FastAPI
from pydantic import BaseModel

from modules.domain_intelligence import analyze_domain
from modules.input_classifier import classify_input
from modules.rdap_intelligence import analyze_rdap
from modules.ip_intelligence import analyze_ip, analyze_ip_network, analyze_asn, analyze_ip_full
from modules.ip_threat_intelligence import analyze_ip_threat
from modules.ip_risk_overview import analyze_ip_risk_overview

app = FastAPI(
    title="TRACE Intelligence",
    description="Digital Identity Intelligence & Cyber Threat Intelligence Platform",
    version="0.1.0"
)


class SearchRequest(BaseModel):
    query: str


@app.get("/")
def home():
    return {
        "message": "TRACE Intelligence API is running!",
        "version": "0.1.0",
        "status": "operational"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


@app.post("/api/search/classify")
def classify_search(request: SearchRequest):
    result = classify_input(request.query)

    return {
        "success": result["valid"],
        "analysis": result
    }

@app.post("/api/intelligence/domain")
def domain_analysis(request: SearchRequest):
        result = analyze_domain(request.query)

        return {
                 "module": "Domain Intelligence",
                 "analysis": result
            }

@app.post("/api/intelligence/rdap")
def rdap_analysis(request: SearchRequest):
    result = analyze_rdap(request.query)

    return {
        "module": "RDAP Intelligence",
        "analysis": result
    }

@app.post("/api/intelligence/ip")
def ip_analysis(request: SearchRequest):
     result = analyze_ip(request.query)

     return {
          "module": "IP Intelligence",
          "analysis": result
     }

@app.post("/api/intelligence/ip/network")
def ip_network_analysis(request: SearchRequest):
    result = analyze_ip_network(request.query)

    return {
        "module": "IP Network Intelligence",
        "analysis": result
    }

@app.post("/api/intelligence/ip/asn")
def ip_asn_analysis(request: SearchRequest):
    result = analyze_asn(request.query)

    return {
        "module": "ASN Intelligence",
        "analysis": result
    }

@app.post("/api/intelligence/ip/full")
def ip_full_analysis(request: SearchRequest):
    result = analyze_ip_full(request.query)

    return {
        "module": "Full IP Intelligence",
        "analysis": result
    }

@app.post("/api/intelligence/ip/threat")
def ip_threat_analysis(request: SearchRequest):
    result = analyze_ip_threat(request.query)

    return {
        "module": "IP Threat Intelligence",
        "analysis": result
    }

@app.post("/api/intelligence/ip/risk-overview")
def ip_risk_overview(request: SearchRequest):
    result = analyze_ip_risk_overview(request.query)

    return {
        "module": "IP Risk Overview",
        "analysis": result
    }