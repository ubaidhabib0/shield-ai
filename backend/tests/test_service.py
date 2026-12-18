import os
import tempfile
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from main import app
import service

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.env=patch.dict(os.environ,{"DATABASE_URL":"sqlite:///"+self.temp.name+"/test.sqlite3","SHIELD_ENV":"development","REDIS_URL":"","AI_CHAT_URL":""})
        self.env.start()
        service._store=None
        service._windows.clear()
        self.client=TestClient(app)
    def tearDown(self):
        service._store=None
        self.env.stop()
        self.temp.cleanup()
    def account(self,name):
        data={"username":name,"password":"a long test password"}
        self.assertEqual(self.client.post("/api/v1/auth/register",json=data).status_code,201)
        token=self.client.post("/api/v1/auth/login",json=data).json()["access_token"]
        return {"Authorization":"Bearer "+token}
    def test_message(self):
        result=self.client.post("/api/v1/messages/scan",json={"text":"Urgent: send OTP and claim reward"})
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()["score"],65)
        self.assertNotIn("send OTP",str(result.json()))
    def test_isolation_and_clear(self):
        a=self.account("alice"); b=self.account("bobby")
        self.assertEqual(self.client.post("/api/v1/history",headers=a,json={"kind":"url","score":30,"signal_count":2}).status_code,201)
        self.assertEqual(len(self.client.get("/api/v1/history",headers=a).json()["items"]),1)
        self.assertEqual(self.client.get("/api/v1/history",headers=b).json()["items"],[])
        self.assertEqual(self.client.delete("/api/v1/history",headers=a).status_code,200)
        self.assertEqual(self.client.get("/api/v1/history",headers=a).json()["items"],[])
    def test_logout(self):
        a=self.account("alice")
        self.assertEqual(self.client.post("/api/v1/auth/logout",headers=a).status_code,200)
        self.assertEqual(self.client.get("/api/v1/history",headers=a).status_code,401)
    def test_requires_auth(self):
        self.assertEqual(self.client.get("/api/v1/history").status_code,401)
    def test_explain_no_ai(self):
        r=self.client.post("/api/v1/explain",json={"kind":"url","score":0,"signal_count":0})
        self.assertEqual(r.json()["engine"],"local guidance")
    def test_rate_limit(self):
        data={"username":"fake-user","password":"a long test password"}
        for _ in range(8): self.assertEqual(self.client.post("/api/v1/auth/login",json=data).status_code,401)
        self.assertEqual(self.client.post("/api/v1/auth/login",json=data).status_code,429)

if __name__=="__main__": unittest.main()
