import unittest
from fastapi.testclient import TestClient
from main import app

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
    def test_health(self):
        self.assertEqual(self.client.get("/health").json()["status"], "ok")
    def test_security_headers(self):
        r=self.client.get("/health")
        self.assertEqual(r.headers["cache-control"],"no-store")
        self.assertEqual(r.headers["x-content-type-options"],"nosniff")
        self.assertEqual(r.headers["x-frame-options"],"DENY")
    def test_plain(self):
        result = self.client.post("/api/v1/scan", json={"url":"https://example.org"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["score"], 0)
    def test_warning_signals(self):
        result = self.client.post("/api/v1/scan", json={"url":"http://example.org@192.0.2.5/verify"})
        self.assertEqual(result.json()["score"],100)
        self.assertEqual(len(result.json()["signals"]),4)
    def test_shortener(self):
        result = self.client.post("/api/v1/scan", json={"url":"https://bit.ly/x"})
        self.assertEqual(result.json()["score"],20)
    def test_invalid(self):
        for url in ("", "hello world", "ftp://example.com", "https://", "https://example.org:bad"):
            with self.subTest(url=url):
                self.assertEqual(self.client.post("/api/v1/scan", json={"url":url}).status_code,422)
    def test_body_limit(self):
        result=self.client.post("/api/v1/scan",content=b"x"*17000,headers={"Content-Type":"application/json"})
        self.assertEqual(result.status_code,413)
    def test_oversized(self):
        self.assertEqual(self.client.post("/api/v1/scan",json={"url":"https://example.org/"+ "a"*2048}).status_code,422)
    def test_normalize(self):
        self.assertEqual(self.client.post("/api/v1/scan",json={"url":"example.org"}).json()["url"],"https://example.org")
    def test_scores_capped(self):
        result = self.client.post("/api/v1/scan", json={"url":"http://x@xn--abc.def.ghi.jkl.mno.example/verify"})
        self.assertLessEqual(result.json()["score"],100)
    def test_loopback_no_fetch(self):
        result = self.client.post("/api/v1/scan",json={"url":"http://127.0.0.1:1"})
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()["score"],50)
