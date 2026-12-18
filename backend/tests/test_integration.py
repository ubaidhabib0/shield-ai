"""Run only with explicitly disposable infrastructure supplied by CI."""
import os
import unittest
import secrets
from security import Store
from service import limit
from fastapi import HTTPException
from starlette.requests import Request
from unittest.mock import patch

class InfrastructureTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv("SHIELD_TEST_POSTGRES"),"No disposable PostgreSQL supplied")
    def test_postgres(self):
        db=Store(os.environ["SHIELD_TEST_POSTGRES"])
        name="test_"+secrets.token_hex(8)
        uid=db.register(name,"a long password for CI testing")
        self.assertIsNotNone(uid)
        token=db.login(name,"a long password for CI testing")
        self.assertEqual(db.session(token),uid)
        db.record(uid,"url",12,1)
        self.assertEqual(db.history(uid)[0]["score"],12)
        db.clear(uid)
        self.assertEqual(db.history(uid),[])
        db.logout(token)
        self.assertIsNone(db.session(token))
        token=db.login(name,"a long password for CI testing")
        db.record(uid,"url",10,1)
        code, expiry=db.issue_recovery(uid,"a long password for CI testing")
        self.assertTrue(db.recover(name,code,"a newer password for CI testing"))
        self.assertFalse(db.recover(name,code,"a different password for CI testing"))
        self.assertIsNone(db.session(token))
        token=db.login(name,"a newer password for CI testing")
        self.assertTrue(db.delete_account(uid,"a newer password for CI testing"))
        self.assertIsNone(db.session(token))
        self.assertEqual(db.history(uid),[])
    @unittest.skipUnless(os.getenv("SHIELD_TEST_REDIS"),"No disposable Redis supplied")
    def test_redis(self):
        req=Request({"type":"http","method":"GET","path":"/","headers":[],"client":("127.0.0.7",1)})
        with patch.dict(os.environ,{"REDIS_URL":os.environ["SHIELD_TEST_REDIS"]}):
            scope="ci-"+secrets.token_hex(8)
            limit(req,scope,1)
            with self.assertRaises(HTTPException) as err: limit(req,scope,1)
            self.assertEqual(err.exception.status_code,429)
