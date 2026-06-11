import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

FINDINGS_PATH = Path("/app/findings/findings.json")

app = FastAPI(title="CloudSec Dashboard API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def load_findings():
    if not FINDINGS_PATH.exists():
        return {
            "message": "No findings file found. Run the scanner first.",
            "findings": [],
            "total_findings": 0,
        }

    with open(FINDINGS_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


@app.get("/")
def root():
    return {
        "project": "CloudSec Kubernetes Lab",
        "description": "Cloud security findings dashboard API",
        "endpoints": ["/summary", "/findings", "/critical", "/high"],
    }


@app.get("/summary")
def summary():
    data = load_findings()
    return {
        "scan_time": data.get("scan_time"),
        "total_findings": data.get("total_findings", 0),
        "critical_findings": data.get("critical_findings", 0),
        "high_findings": data.get("high_findings", 0),
    }


@app.get("/findings")
def findings():
    return load_findings()


@app.get("/critical")
def critical_findings():
    data = load_findings()
    return [
        finding
        for finding in data.get("findings", [])
        if finding.get("severity") == "CRITICAL"
    ]


@app.get("/high")
def high_findings():
    data = load_findings()
    return [
        finding
        for finding in data.get("findings", [])
        if finding.get("severity") == "HIGH"
    ]