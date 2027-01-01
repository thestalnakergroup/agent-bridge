"""Local unit tests for the provider probe parser/verification, not real OAuth."""
import json
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from probe_keycloak_sessions import (
    Forms, ProbeFailure, b64, verify_access, RESOURCE, CLIENT, config_realm,
)


class ProviderProbeUnit(unittest.TestCase):
    def test_form_parser(self):
        parser=Forms()
        parser.feed('<form method="post" action="/login?a=x&amp;b=y"><input name="username">'
                    '<input type="password" name="password"><input type="hidden" name="credentialId" value="">'
                    '<button name="submit">Login</button></form>'
                    '<form method="post" action="/consent"><input type="hidden" name="code" value="abc">'
                    '<input type="submit" name="accept"></form>')
        self.assertEqual(parser.forms[0]["action"],"/login?a=x&b=y")
        self.assertEqual(parser.forms[0]["hidden"],{"credentialId":""})
        self.assertIn("accept",parser.forms[1]["names"])

    def test_disposable_realm_profile(self):
        realm=config_realm("synthetic-password")
        client=next(c for c in realm["clients"] if c["clientId"]==CLIENT)
        self.assertTrue(client["publicClient"])
        self.assertTrue(client["consentRequired"])
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"],"S256")
        self.assertEqual(client["attributes"]["access.token.header.type.rfc9068"],"true")
        self.assertTrue(realm["revokeRefreshToken"])
        self.assertEqual(len(realm["users"]),1)

    def test_signed_access_profile_parser(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        public=key.public_key().public_numbers()
        integer=lambda n:b64(n.to_bytes((n.bit_length()+7)//8,"big"))
        keys={"keys":[{"kid":"test","kty":"RSA","n":integer(public.n),"e":integer(public.e)}]}
        now=int(time.time())
        issuer="https://127.0.0.1:18443/realms/test"
        claims={"iss":issuer,"sub":"synthetic","sid":"synthetic-session","client_id":CLIENT,"azp":CLIENT,
                "aud":RESOURCE,"iat":now-1,"exp":now+60,"scope":"openid bridge:access"}
        def sign(payload):
            data=(b64(json.dumps({"alg":"RS256","typ":"at+jwt","kid":"test"}).encode())+"."+
                  b64(json.dumps(payload).encode())).encode()
            return data.decode()+"."+b64(key.sign(data,padding.PKCS1v15(),hashes.SHA256()))
        session,flags=verify_access(sign(claims),keys,issuer)
        self.assertEqual(session["session_id"],"synthetic-session")
        self.assertTrue(all(flags.values()))
        _,flags=verify_access(sign({**claims,"aud":[RESOURCE,"other"]}),keys,issuer)
        self.assertFalse(flags["exact_audience"])
        with self.assertRaises(ProbeFailure):
            verify_access(sign({**claims,"sid":""}),keys,issuer)
        with self.assertRaises(ProbeFailure):
            verify_access(sign({**claims,"aud":"wrong-resource"}),keys,issuer)
