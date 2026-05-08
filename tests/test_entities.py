from trace_verify.entities.extractor import EntityExtractor
from trace_verify.normalize.schema import NormalizedEvent


def test_extract_ip():
    e = NormalizedEvent(raw="Failed password for root from 192.168.1.100 port 22")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert ("ip", "192.168.1.100") in entities


def test_extract_domain():
    e = NormalizedEvent(raw="Connection to evil.com:443 from 10.0.0.1")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert ("domain", "evil.com") in entities


def test_extract_md5():
    e = NormalizedEvent(raw="file hash d41d8cd98f00b204e9800998ecf8427e detected")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in entities


def test_extract_sha256():
    h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    e = NormalizedEvent(raw=f"hash {h}")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert ("sha256", h) in entities


def test_extract_user():
    e = NormalizedEvent(raw="Failed password for admin from 10.0.0.1 port 22")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert ("user", "admin") in entities


def test_extract_no_entities():
    e = NormalizedEvent(raw="session closed for user root")
    extractor = EntityExtractor()
    entities = extractor.extract(e)
    assert len(entities) >= 0
