"""Tests for project data models."""
import pytest
from src.models import Endpoint, DiscoverySource

def test_endpoint_serialization():
    e = Endpoint(
        url="http://test.com/a",
        method="POST",
        source=DiscoverySource.FFUF,
        params=["id", "token"],
        forms=[{"action": "/login", "inputs": []}]
    )
    d = e.to_dict()
    assert d["url"] == "http://test.com/a"
    assert d["source"] == "ffuf"
    
    e2 = Endpoint.from_dict(d)
    assert e2 == e
    assert e2.source == DiscoverySource.FFUF

def test_endpoint_defaults():
    e = Endpoint(url="http://test.com")
    assert e.method == "GET"
    assert e.source == DiscoverySource.CRAWLER
    assert e.params == []
    assert e.forms == []
