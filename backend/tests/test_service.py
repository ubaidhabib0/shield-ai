import os
import tempfile
import unittest
from unittest.mock import patch
import httpx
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
    def test_delete_account(self):
        a=self.account("alice")
        b=self.account("bobby")
        correct={"username":"alice","password":"a long test password"}
        second=self.client.post("/api/v1/auth/login",json=correct).json()["access_token"]
        self.assertEqual(self.client.post("/api/v1/history",headers=a,json={"kind":"url","score":30,"signal_count":2}).status_code,201)
        self.assertEqual(self.client.post("/api/v1/auth/delete-account",json={"password":correct["password"]}).status_code,401)
        self.assertEqual(self.client.post("/api/v1/auth/delete-account",headers=a,json={"password":"wrong password long"}).status_code,401)
        code=self.client.post("/api/v1/auth/recovery-code",headers=a,json={"password":correct["password"]}).json()["recovery_code"]
        self.assertEqual(self.client.post("/api/v1/auth/delete-account",headers=a,json={"password":correct["password"]}).status_code,200)
        self.assertEqual(self.client.post("/api/v1/auth/recover",json={**correct,"recovery_code":code}).status_code,401)
        self.assertEqual(self.client.get("/api/v1/history",headers=a).status_code,401)
        self.assertEqual(self.client.get("/api/v1/history",headers={"Authorization":"Bearer "+second}).status_code,401)
        self.assertEqual(self.client.get("/api/v1/history",headers=b).status_code,200)
        self.assertEqual(self.client.post("/api/v1/auth/login",json=correct).status_code,401)
        with service.store().connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM shield_events").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM shield_recovery").fetchone()[0],0)

    def test_upgrade_legacy_hash(self):
        import hashlib
        salt=b"salt-for-testing"
        password="legacy password long"
        digest=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1).hex()
        with service.store().connect() as db:
            db.execute("INSERT INTO shield_accounts VALUES(?,?,?)",("legacy-id","legacy",salt.hex()+":"+digest))
        self.assertEqual(self.client.post("/api/v1/auth/login",json={"username":"legacy","password":password}).status_code,200)
        with service.store().connect() as db:
            row=db.execute("SELECT password_hash FROM shield_accounts WHERE id=?",("legacy-id",)).fetchone()
        self.assertTrue(row[0].startswith("scrypt-v2:"))
        self.assertEqual(self.client.post("/api/v1/auth/login",json={"username":"legacy","password":password}).status_code,200)

    def test_recovery_rotation_reset_expiry_and_isolation(self):
        a=self.account("alice")
        b=self.account("bobby")
        password="a long test password"
        endpoint="/api/v1/auth/recovery-code"
        reset="/api/v1/auth/recover"
        payload={"username":"alice","password":"a new strong password"}
        self.assertEqual(self.client.post(endpoint,json={"password":password}).status_code,401)
        self.assertEqual(self.client.post(endpoint,headers=a,json={"password":"a wrong password"}).status_code,401)
        first=self.client.post(endpoint,headers=a,json={"password":password}).json()["recovery_code"]
        second=self.client.post(endpoint,headers=a,json={"password":password}).json()["recovery_code"]
        self.assertNotEqual(first,second)
        with service.store().connect() as db:
            digest=db.execute("SELECT digest FROM shield_recovery").fetchone()[0]
        self.assertNotEqual(digest,second)
        self.assertEqual(self.client.post(reset,json={**payload,"recovery_code":first}).status_code,401)
        self.assertEqual(self.client.post(reset,json={**payload,"username":"bobby","recovery_code":second}).status_code,401)
        with service.store().connect() as db:
            db.execute("UPDATE shield_recovery SET expires=0")
        self.assertEqual(self.client.post(reset,json={**payload,"recovery_code":second}).status_code,401)
        third=self.client.post(endpoint,headers=a,json={"password":password}).json()["recovery_code"]
        self.assertEqual(self.client.post(reset,json={**payload,"recovery_code":third}).status_code,200)
        self.assertEqual(self.client.post(reset,json={**payload,"recovery_code":third}).status_code,401)
        self.assertEqual(self.client.get("/api/v1/history",headers=a).status_code,401)
        self.assertEqual(self.client.get("/api/v1/history",headers=b).status_code,200)
        self.assertEqual(self.client.post("/api/v1/auth/login",json={"username":"alice","password":password}).status_code,401)
        self.assertEqual(self.client.post("/api/v1/auth/login",json=payload).status_code,200)
        with service.store().connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM shield_recovery").fetchone()[0],0)

    def test_requires_auth(self):
        self.assertEqual(self.client.get("/api/v1/history").status_code,401)
    def test_explain_no_ai(self):
        r=self.client.post("/api/v1/explain",json={"kind":"url","score":0,"signal_count":0})
        self.assertEqual(r.json()["engine"],"local guidance")
    def test_ai_complete_and_metadata_only(self):
        response=httpx.Response(200,json={"choices":[{"finish_reason":"stop","message":{"content":"Verify the sender independently. Do not share passwords."}}]},request=httpx.Request("POST","https://ai.example.com"))
        with patch.dict(os.environ,{"AI_CHAT_URL":"https://ai.example.com","AI_API_KEY":"test-key","AI_MODEL":"test-model"}), patch("httpx.post",return_value=response) as post:
            r=self.client.post("/api/v1/explain",json={"kind":"message","score":45,"signal_count":2,"text":"PRIVATE SAMPLE"})
        self.assertEqual(r.json()["engine"],"AI explanation (not a verdict)")
        self.assertNotIn("PRIVATE SAMPLE",str(post.call_args.kwargs["json"]))
    def test_ai_incomplete_and_unavailable_fall_back(self):
        response=httpx.Response(200,json={"choices":[{"finish_reason":"length","message":{"content":"A partial answer"}}]},request=httpx.Request("POST","https://ai.example.com"))
        with patch.dict(os.environ,{"AI_CHAT_URL":"https://ai.example.com","AI_API_KEY":"test-key","AI_MODEL":"test-model"}):
            for effect in (response,httpx.ConnectError("unavailable")):
                with patch("httpx.post",side_effect=[effect]):
                    r=self.client.post("/api/v1/explain",json={"kind":"message","score":45,"signal_count":2})
                self.assertEqual(r.status_code,200)
                self.assertEqual(r.json()["engine"],"local guidance (AI unavailable)")
                self.assertTrue(r.json()["text"].endswith("."))
    def test_ai_shared_budget_falls_back(self):
        with patch.dict(os.environ,{"AI_CHAT_URL":"https://ai.example.com","AI_API_KEY":"test-key","AI_MODEL":"test-model"}), patch("httpx.post") as post:
            original=service.limit
            def limit(request,scope="scan",count=30,**kwargs):
                if kwargs.get("shared"):
                    from fastapi import HTTPException
                    raise HTTPException(429,"budget")
                return original(request,scope,count,**kwargs)
            with patch("service.limit",side_effect=limit):
                r=self.client.post("/api/v1/explain",json={"kind":"message","score":45,"signal_count":2})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["engine"],"local guidance (AI temporarily unavailable)")
            post.assert_not_called()
    def test_rate_limit(self):
        data={"username":"fake-user","password":"a long test password"}
        # Use the service's own clock; do not freeze the event loop's clock.
        # Otherwise slow password hashing can cross the minute boundary.
        with patch("service.time") as clock:
            clock.monotonic.return_value=120.0
            for _ in range(8):
                self.assertEqual(self.client.post("/api/v1/auth/login",json=data).status_code,401)
            self.assertEqual(self.client.post("/api/v1/auth/login",json=data).status_code,429)
            clock.monotonic.return_value=180.0
            self.assertEqual(self.client.post("/api/v1/auth/login",json=data).status_code,401)

if __name__=="__main__": unittest.main()
